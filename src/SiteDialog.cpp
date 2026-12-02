#include "SiteDialog.h"
#include "Importer.h"
#include "SessionManager.h"
#include "UtfUtils.h"

#ifdef DCSFTP_HAVE_QT6
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QCursor>
#include <QDialog>
#include <QDialogButtonBox>
#include <QEvent>
#include <QFileDialog>
#include <QFontDatabase>
#include <QFormLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QMetaObject>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QTabWidget>
#include <QTableWidget>
#include <QThread>
#include <QVBoxLayout>
#include <QWidget>
#endif

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <memory>
#include <thread>
#include <vector>

namespace dcsftp {

namespace {

#ifdef DCSFTP_HAVE_QT6
template <typename Fn>
auto runOnGuiThread(Fn&& fn) -> decltype(fn()) {
    using Ret = decltype(fn());
    QCoreApplication* app = QApplication::instance();
    if (!app) {
        return Ret{};
    }
    if (QThread::currentThread() == app->thread()) {
        return fn();
    }
    Ret result{};
    QMetaObject::invokeMethod(
        app,
        [&]() { result = fn(); },
        Qt::BlockingQueuedConnection);
    return result;
}

QWidget* activeParentWindow() {
    // Do NOT parent raw C++ QDialogs to Lazarus/libQt6Pas-owned QWidgets (can trigger
    // LCL child-widget event filter re-entrancy / EAccessViolation in doublecmd).
    // ApplicationModal top-level dialogs stay cleanly isolated while remaining modal.
    return nullptr;
}

void configureModalDialog(QDialog& dlg) {
    dlg.setWindowModality(Qt::ApplicationModal);
    dlg.setWindowFlag(Qt::WindowContextHelpButtonHint, false);
}

// Prevents window-manager 'X' close while a background worker could invoke a BlockingQueuedConnection
// prompt on the GUI thread (eliminating any join-on-GUI-thread deadlock).
class BusyCloseGuard final : public QObject {
public:
    explicit BusyCloseGuard(const std::atomic<bool>& busyFlag, QObject* parent = nullptr)
        : QObject(parent), busy_(busyFlag) {}

protected:
    bool eventFilter(QObject* watched, QEvent* ev) override {
        if (ev && ev->type() == QEvent::Close && busy_.load()) {
            ev->ignore();
            return true;
        }
        return QObject::eventFilter(watched, ev);
    }

private:
    const std::atomic<bool>& busy_;
};

QString formatBytesHuman(uint64_t bytes) {
    if (bytes >= 1024ULL * 1024 * 1024) {
        return QStringLiteral("%1 GiB (%2 B)")
            .arg(static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0), 0, 'f', 2)
            .arg(bytes);
    }
    if (bytes >= 1024ULL * 1024) {
        return QStringLiteral("%1 MiB (%2 B)")
            .arg(static_cast<double>(bytes) / (1024.0 * 1024.0), 0, 'f', 2)
            .arg(bytes);
    }
    if (bytes >= 1024ULL) {
        return QStringLiteral("%1 KiB (%2 B)")
            .arg(static_cast<double>(bytes) / 1024.0, 0, 'f', 1)
            .arg(bytes);
    }
    return QStringLiteral("%1 B").arg(bytes);
}
#endif

} // namespace

void registerQtDialogHandlers() {
#ifdef DCSFTP_HAVE_QT6
    PasswordStore::instance().setPromptHandler(
        [](const SiteProfile& site, const std::string& promptText, bool askUsername) {
            return showPasswordPromptDialog(site, promptText, askUsername);
        });
    PasswordStore::instance().setHostKeyHandler(
        [](const HostKeyVerifyInfo& info) {
            return showHostKeyVerifyDialog(info);
        });
#endif
}

SiteEditorResult showSiteEditorDialog(const SiteProfile& initial, bool isNewSite) {
#ifdef DCSFTP_HAVE_QT6
    return runOnGuiThread([&]() -> SiteEditorResult {
        SiteEditorResult res;
        res.profile = initial;

        QDialog dlg(activeParentWindow());
        configureModalDialog(dlg);
        dlg.setWindowTitle(isNewSite
            ? QStringLiteral("dc-sftp — New Connection")
            : QStringLiteral("dc-sftp — Edit Connection: %1").arg(QString::fromStdString(initial.name)));
        dlg.setMinimumWidth(560);

        auto* mainLay = new QVBoxLayout(&dlg);
        auto* tabs = new QTabWidget(&dlg);
        mainLay->addWidget(tabs);

        // --- Tab 1: Connection ---
        auto* connTab = new QWidget(&dlg);
        auto* connForm = new QFormLayout(connTab);

        auto* nameEdit = new QLineEdit(QString::fromStdString(initial.name), connTab);
        nameEdit->setPlaceholderText(QStringLiteral("e.g. LXC-Web or Proxmox-NAS"));
        connForm->addRow(QStringLiteral("Connection name:"), nameEdit);

        auto* folderCombo = new QComboBox(connTab);
        folderCombo->setEditable(true);
        folderCombo->addItem(QString());
        for (const auto& f : SiteConfig::instance().folders()) {
            folderCombo->addItem(QString::fromStdString(f));
        }
        folderCombo->setCurrentText(QString::fromStdString(initial.fromSshConfig ? "" : initial.folder));
        folderCombo->lineEdit()->setPlaceholderText(QStringLiteral("Optional folder (e.g. Proxmox)"));
        connForm->addRow(QStringLiteral("Folder:"), folderCombo);

        auto* protoCombo = new QComboBox(connTab);
        protoCombo->addItem(QStringLiteral("SFTP (SSH)"), static_cast<int>(Protocol::Sftp));
        protoCombo->addItem(QStringLiteral("SCP (SSH — minimal hosts)"), static_cast<int>(Protocol::Scp));
        protoCombo->addItem(QStringLiteral("FTP"), static_cast<int>(Protocol::Ftp));
        protoCombo->addItem(QStringLiteral("FTPS (Explicit TLS)"), static_cast<int>(Protocol::FtpsExplicit));
        protoCombo->addItem(QStringLiteral("FTPS (Implicit TLS)"), static_cast<int>(Protocol::FtpsImplicit));
        for (int i = 0; i < protoCombo->count(); ++i) {
            if (protoCombo->itemData(i).toInt() == static_cast<int>(initial.protocol)) {
                protoCombo->setCurrentIndex(i);
                break;
            }
        }
        connForm->addRow(QStringLiteral("Protocol:"), protoCombo);

        auto* hostRow = new QHBoxLayout();
        auto* hostEdit = new QLineEdit(QString::fromStdString(initial.host), connTab);
        hostEdit->setPlaceholderText(QStringLiteral("192.168.1.50 or hostname"));
        auto* portSpin = new QSpinBox(connTab);
        portSpin->setRange(1, 65535);
        portSpin->setValue(initial.effectivePort());
        hostRow->addWidget(hostEdit, 1);
        hostRow->addWidget(new QLabel(QStringLiteral("Port:"), connTab));
        hostRow->addWidget(portSpin);
        connForm->addRow(QStringLiteral("Host:"), hostRow);

        auto* userEdit = new QLineEdit(QString::fromStdString(initial.username), connTab);
        userEdit->setPlaceholderText(QStringLiteral("root (or blank for anonymous FTP / ~/.ssh/config)"));
        connForm->addRow(QStringLiteral("Username:"), userEdit);

        const bool hadSavedPwd = !isNewSite && PasswordStore::instance().hasSavedSecret(initial);

        auto* passRow = new QHBoxLayout();
        auto* passEdit = new QLineEdit(connTab);
        passEdit->setEchoMode(QLineEdit::Password);
        passEdit->setPlaceholderText(hadSavedPwd
            ? QStringLiteral("Password saved (leave empty to keep)")
            : QStringLiteral("Leave empty to use SSH key / agent or prompt on connect"));
        auto* showPassChk = new QCheckBox(QStringLiteral("Show"), connTab);
        QObject::connect(showPassChk, &QCheckBox::toggled, passEdit, [passEdit](bool on) {
            passEdit->setEchoMode(on ? QLineEdit::Normal : QLineEdit::Password);
        });
        passRow->addWidget(passEdit, 1);
        passRow->addWidget(showPassChk);
        connForm->addRow(QStringLiteral("Password:"), passRow);

        auto* saveKeyringChk = new QCheckBox(
            QStringLiteral("Remember password (KWallet / encrypted vault)"), connTab);
        saveKeyringChk->setChecked(isNewSite || initial.savePasswordInKeyring || hadSavedPwd);
        bool userToggledSave = false;
        QObject::connect(saveKeyringChk, &QCheckBox::clicked, &dlg, [&]() { userToggledSave = true; });
        QObject::connect(passEdit, &QLineEdit::textEdited, &dlg, [&](const QString& txt) {
            if (!userToggledSave && !txt.isEmpty()) {
                saveKeyringChk->setChecked(true);
            }
        });
        connForm->addRow(QString(), saveKeyringChk);

        auto* remoteDirEdit = new QLineEdit(QString::fromStdString(initial.remoteDir.empty() ? "/" : initial.remoteDir), connTab);
        remoteDirEdit->setPlaceholderText(QStringLiteral("/ (or ~ for login home directory)"));
        connForm->addRow(QStringLiteral("Remote directory:"), remoteDirEdit);

        tabs->addTab(connTab, QStringLiteral("Connection"));

        // --- Tab 2: SSH / FTP Advanced ---
        auto* advTab = new QWidget(&dlg);
        auto* advLay = new QVBoxLayout(advTab);

        auto* sshGroup = new QGroupBox(QStringLiteral("SSH / SFTP / SCP"), advTab);
        auto* sshForm = new QFormLayout(sshGroup);

        auto* keyRow = new QHBoxLayout();
        auto* keyEdit = new QLineEdit(QString::fromStdString(initial.privateKeyPath), sshGroup);
        keyEdit->setPlaceholderText(QStringLiteral("Optional (e.g. ~/.ssh/id_ed25519)"));
        auto* browseKeyBtn = new QPushButton(QStringLiteral("Browse..."), sshGroup);
        QObject::connect(browseKeyBtn, &QPushButton::clicked, &dlg, [&]() {
            const char* home = std::getenv("HOME");
            QString startDir = home ? QString::fromUtf8(home) + QStringLiteral("/.ssh") : QString();
            QString picked = QFileDialog::getOpenFileName(&dlg, QStringLiteral("Select SSH Private Key"), startDir);
            if (!picked.isEmpty()) keyEdit->setText(picked);
        });
        keyRow->addWidget(keyEdit, 1);
        keyRow->addWidget(browseKeyBtn);
        sshForm->addRow(QStringLiteral("Private key:"), keyRow);

        auto* jumpEdit = new QLineEdit(QString::fromStdString(initial.proxyJump), sshGroup);
        jumpEdit->setPlaceholderText(QStringLiteral("Optional ProxyJump (e.g. root@pve-host)"));
        sshForm->addRow(QStringLiteral("ProxyJump:"), jumpEdit);

        auto* aliasEdit = new QLineEdit(QString::fromStdString(initial.sshConfigAlias), sshGroup);
        aliasEdit->setPlaceholderText(QStringLiteral("Optional Host alias from ~/.ssh/config"));
        sshForm->addRow(QStringLiteral("SSH config alias:"), aliasEdit);

        auto* agentChk = new QCheckBox(QStringLiteral("Use ssh-agent and default ~/.ssh keys"), sshGroup);
        agentChk->setChecked(initial.useSshAgent);
        sshForm->addRow(QString(), agentChk);

        advLay->addWidget(sshGroup);

        auto* ftpGroup = new QGroupBox(QStringLiteral("FTP / FTPS"), advTab);
        auto* ftpForm = new QFormLayout(ftpGroup);

        auto* passiveChk = new QCheckBox(QStringLiteral("Passive mode (EPSV / PASV — recommended)"), ftpGroup);
        passiveChk->setChecked(initial.ftpPassive);
        ftpForm->addRow(passiveChk);

        auto* mlsdChk = new QCheckBox(QStringLiteral("Use MLSD directory listing (auto-fallback to LIST)"), ftpGroup);
        mlsdChk->setChecked(initial.useMlsd);
        ftpForm->addRow(mlsdChk);

        auto* verifyTlsChk = new QCheckBox(QStringLiteral("Verify FTPS TLS certificate (uncheck for self-signed)"), ftpGroup);
        verifyTlsChk->setChecked(initial.verifyTlsCert);
        ftpForm->addRow(verifyTlsChk);

        auto* charsetCombo = new QComboBox(ftpGroup);
        charsetCombo->setEditable(true);
        charsetCombo->addItems({
            QStringLiteral("UTF-8"),
            QStringLiteral("WINDOWS-1250"),
            QStringLiteral("ISO-8859-2"),
            QStringLiteral("WINDOWS-1252"),
            QStringLiteral("CP852")
        });
        charsetCombo->setCurrentText(QString::fromStdString(initial.charset.empty() ? "UTF-8" : initial.charset));
        ftpForm->addRow(QStringLiteral("Filename charset:"), charsetCombo);

        auto* proxyEdit = new QLineEdit(QString::fromStdString(initial.proxyUrl), ftpGroup);
        proxyEdit->setPlaceholderText(QStringLiteral("Optional (e.g. socks5h://127.0.0.1:1080 or http://proxy:8080)"));
        ftpForm->addRow(QStringLiteral("Proxy URL:"), proxyEdit);

        auto* initCmdsEdit = new QLineEdit(QString::fromStdString(initial.initCommands), ftpGroup);
        initCmdsEdit->setPlaceholderText(QStringLiteral("Optional semicolon-separated commands (e.g. OPTS UTF8 ON)"));
        ftpForm->addRow(QStringLiteral("Init commands:"), initCmdsEdit);

        advLay->addWidget(ftpGroup);

        auto* netGroup = new QGroupBox(QStringLiteral("Timeouts & Speed Limit"), advTab);
        auto* netForm = new QFormLayout(netGroup);
        auto* timeoutSpin = new QSpinBox(netGroup);
        timeoutSpin->setRange(3, 120);
        timeoutSpin->setSuffix(QStringLiteral(" s"));
        timeoutSpin->setValue(initial.connectTimeoutSec);
        netForm->addRow(QStringLiteral("Connect timeout:"), timeoutSpin);

        auto* keepAliveSpin = new QSpinBox(netGroup);
        keepAliveSpin->setRange(0, 300);
        keepAliveSpin->setSuffix(QStringLiteral(" s (0 = off)"));
        keepAliveSpin->setValue(initial.keepAliveSec);
        netForm->addRow(QStringLiteral("TCP keep-alive:"), keepAliveSpin);

        auto* speedSpin = new QSpinBox(netGroup);
        speedSpin->setRange(0, 1048576);
        speedSpin->setSingleStep(100);
        speedSpin->setSuffix(QStringLiteral(" KiB/s (0 = unlimited)"));
        speedSpin->setValue(initial.speedLimitKbps);
        netForm->addRow(QStringLiteral("Speed limit:"), speedSpin);

        advLay->addWidget(netGroup);
        advLay->addStretch();
        tabs->addTab(advTab, QStringLiteral("Advanced"));

        auto updateProtocolUi = [&]() {
            Protocol p = static_cast<Protocol>(protoCombo->currentData().toInt());
            const bool isSsh = (p == Protocol::Sftp || p == Protocol::Scp);
            sshGroup->setEnabled(isSsh);
            ftpGroup->setEnabled(!isSsh);
        };
        updateProtocolUi();

        QObject::connect(protoCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), &dlg, [&](int) {
            Protocol p = static_cast<Protocol>(protoCombo->currentData().toInt());
            int curPort = portSpin->value();
            if (curPort == 22 || curPort == 21 || curPort == 990) {
                portSpin->setValue(defaultPortForProtocol(p));
            }
            updateProtocolUi();
        });

        auto buildProfile = [&]() -> SiteProfile {
            SiteProfile p = initial;
            p.name = utf::trim(nameEdit->text().toStdString());
            p.folder = utf::trim(folderCombo->currentText().toStdString());
            p.protocol = static_cast<Protocol>(protoCombo->currentData().toInt());
            p.host = utf::trim(hostEdit->text().toStdString());
            p.port = static_cast<uint16_t>(portSpin->value());
            p.username = utf::trim(userEdit->text().toStdString());
            p.remoteDir = utf::trim(remoteDirEdit->text().toStdString());
            if (p.remoteDir.empty()) p.remoteDir = "/";
            p.privateKeyPath = utf::trim(keyEdit->text().toStdString());
            p.proxyJump = utf::trim(jumpEdit->text().toStdString());
            p.sshConfigAlias = utf::trim(aliasEdit->text().toStdString());
            p.useSshAgent = agentChk->isChecked();
            p.ftpPassive = passiveChk->isChecked();
            p.useMlsd = mlsdChk->isChecked();
            p.verifyTlsCert = verifyTlsChk->isChecked();
            p.charset = utf::trim(charsetCombo->currentText().toStdString());
            if (p.charset.empty()) p.charset = "UTF-8";
            p.proxyUrl = utf::trim(proxyEdit->text().toStdString());
            p.initCommands = utf::trim(initCmdsEdit->text().toStdString());
            p.savePasswordInKeyring = saveKeyringChk->isChecked();
            p.connectTimeoutSec = timeoutSpin->value();
            p.keepAliveSec = keepAliveSpin->value();
            p.speedLimitKbps = speedSpin->value();
            p.fromSshConfig = false;
            if (p.name.empty()) p.name = !p.sshConfigAlias.empty() ? p.sshConfigAlias : p.host;
            p.id = p.fullVirtualPath();
            return p;
        };

        // Status label for Test Connection
        auto* statusLbl = new QLabel(&dlg);
        statusLbl->setWordWrap(true);
        mainLay->addWidget(statusLbl);

        // Action row
        auto* btnRow = new QHBoxLayout();
        auto* testBtn = new QPushButton(QStringLiteral("Test Connection"), &dlg);
        btnRow->addWidget(testBtn);

        auto* sshBtn = new QPushButton(QStringLiteral("Open SSH"), &dlg);
        sshBtn->setEnabled(initial.protocol == Protocol::Sftp || initial.protocol == Protocol::Scp);
        QObject::connect(protoCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), sshBtn, [protoCombo, sshBtn](int) {
            Protocol p = static_cast<Protocol>(protoCombo->currentData().toInt());
            sshBtn->setEnabled(p == Protocol::Sftp || p == Protocol::Scp);
        });
        btnRow->addWidget(sshBtn);

        if (!isNewSite && !initial.fromSshConfig) {
            auto* delBtn = new QPushButton(QStringLiteral("Delete"), &dlg);
            btnRow->addWidget(delBtn);
            QObject::connect(delBtn, &QPushButton::clicked, &dlg, [&]() {
                if (QMessageBox::question(&dlg, QStringLiteral("Delete Connection"),
                        QStringLiteral("Delete connection '%1'?").arg(QString::fromStdString(initial.fullVirtualPath())))
                    == QMessageBox::Yes) {
                    res.deleted = true;
                    dlg.accept();
                }
            });
        }

        btnRow->addStretch();
        auto* box = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, &dlg);
        btnRow->addWidget(box);
        mainLay->addLayout(btnRow);

        std::atomic<bool> testingNow{false};
        BusyCloseGuard closeGuard(testingNow, &dlg);
        dlg.installEventFilter(&closeGuard);

        std::thread testWorker;
        auto joinTestWorker = [&]() {
            if (testWorker.joinable()) testWorker.join();
        };

        QObject::connect(testBtn, &QPushButton::clicked, &dlg, [&]() {
            SiteProfile p = buildProfile();
            if (p.host.empty() && p.sshConfigAlias.empty()) {
                statusLbl->setText(QStringLiteral("Please enter a host or SSH alias first."));
                return;
            }
            if (!passEdit->text().isEmpty()) {
                PasswordStore::instance().put(p, passEdit->text().toStdString(), false);
            }
            joinTestWorker();
            testingNow.store(true);
            testBtn->setEnabled(false);
            box->setEnabled(false);
            statusLbl->setStyleSheet(QString());
            statusLbl->setText(QStringLiteral("Testing connection..."));

            testWorker = std::thread([p, &dlg, &testingNow, testBtn, box, statusLbl]() {
                std::string summary;
                auto r = SessionManager::instance().testConnection(p, summary);
                const bool ok = r.ok();
                QString qsum = QString::fromStdString(summary);
                testingNow.store(false);
                QMetaObject::invokeMethod(&dlg, [testBtn, box, statusLbl, ok, qsum]() {
                    statusLbl->setStyleSheet(ok ? QStringLiteral("color: #2e8b57;") : QStringLiteral("color: #c0392b;"));
                    statusLbl->setText(qsum);
                    testBtn->setEnabled(true);
                    box->setEnabled(true);
                }, Qt::QueuedConnection);
            });
        });

        QObject::connect(sshBtn, &QPushButton::clicked, &dlg, [&]() {
            SiteProfile p = buildProfile();
            if (p.host.empty() && p.sshConfigAlias.empty()) return;
            res.profile = p;
            res.openSsh = true;
            SessionManager::instance().launchSshTerminal(p, p.remoteDir);
        });

        QObject::connect(box, &QDialogButtonBox::accepted, &dlg, [&]() {
            SiteProfile p = buildProfile();
            if (p.host.empty() && p.sshConfigAlias.empty()) {
                QMessageBox::warning(&dlg, QStringLiteral("Missing Host"),
                                     QStringLiteral("Please specify a host address or SSH config alias."));
                return;
            }
            if (p.name.empty() || p.name.find('/') != std::string::npos || p.name.find('\\') != std::string::npos) {
                QMessageBox::warning(&dlg, QStringLiteral("Invalid Name"),
                                     QStringLiteral("Connection name cannot be empty or contain slashes."));
                return;
            }
            res.saved = true;
            res.profile = std::move(p);
            if (!passEdit->text().isEmpty()) {
                res.passwordChanged = true;
                res.newPassword = passEdit->text().toStdString();
            }
            dlg.accept();
        });
        QObject::connect(box, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);

        dlg.exec();
        joinTestWorker();
        return res;
    });
#else
    (void)initial;
    (void)isNewSite;
    return SiteEditorResult{};
#endif
}

int showImportConnectionsDialog() {
#ifdef DCSFTP_HAVE_QT6
    return runOnGuiThread([&]() -> int {
        QDialog dlg(activeParentWindow());
        configureModalDialog(dlg);
        dlg.setWindowTitle(QStringLiteral("dc-sftp — Import Connections"));
        dlg.setMinimumSize(680, 480);

        auto* lay = new QVBoxLayout(&dlg);

        auto* srcRow = new QHBoxLayout();
        auto* srcCombo = new QComboBox(&dlg);
        srcCombo->addItem(QStringLiteral("Double Commander (ftp.ini)"), 0);
        srcCombo->addItem(QStringLiteral("FileZilla (sitemanager.xml)"), 1);
        srcCombo->addItem(QStringLiteral("WinSCP (WinSCP.ini)"), 2);
        srcRow->addWidget(new QLabel(QStringLiteral("Source:"), &dlg));
        srcRow->addWidget(srcCombo);

        auto* pathEdit = new QLineEdit(&dlg);
        auto* browseBtn = new QPushButton(QStringLiteral("Browse..."), &dlg);
        auto* loadBtn = new QPushButton(QStringLiteral("Load"), &dlg);
        srcRow->addWidget(pathEdit, 1);
        srcRow->addWidget(browseBtn);
        srcRow->addWidget(loadBtn);
        lay->addLayout(srcRow);

        auto* folderRow = new QHBoxLayout();
        auto* targetFolderEdit = new QLineEdit(&dlg);
        targetFolderEdit->setPlaceholderText(QStringLiteral("Optional target folder prefix (e.g. Imported-DC, blank = keep original)"));
        folderRow->addWidget(new QLabel(QStringLiteral("Import into folder:"), &dlg));
        folderRow->addWidget(targetFolderEdit, 1);
        lay->addLayout(folderRow);

        auto* table = new QTableWidget(0, 6, &dlg);
        table->setHorizontalHeaderLabels({
            QStringLiteral("Import"), QStringLiteral("Name"), QStringLiteral("Folder"),
            QStringLiteral("Protocol"), QStringLiteral("Host:Port"), QStringLiteral("User")
        });
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
        table->horizontalHeader()->setStretchLastSection(true);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        lay->addWidget(table, 1);

        auto* statusLbl = new QLabel(&dlg);
        lay->addWidget(statusLbl);

        std::vector<ImportedSite> loaded;

        auto refreshTable = [&]() {
            table->setRowCount(static_cast<int>(loaded.size()));
            for (int i = 0; i < static_cast<int>(loaded.size()); ++i) {
                const auto& s = loaded[static_cast<size_t>(i)].profile;
                auto* chkItem = new QTableWidgetItem();
                chkItem->setCheckState(Qt::Checked);
                chkItem->setFlags(Qt::ItemIsEnabled | Qt::ItemIsUserCheckable | Qt::ItemIsSelectable);
                table->setItem(i, 0, chkItem);
                table->setItem(i, 1, new QTableWidgetItem(QString::fromStdString(s.name)));
                table->setItem(i, 2, new QTableWidgetItem(QString::fromStdString(s.folder)));
                table->setItem(i, 3, new QTableWidgetItem(QString::fromUtf8(protocolDisplayName(s.protocol))));
                table->setItem(i, 4, new QTableWidgetItem(QStringLiteral("%1:%2")
                    .arg(QString::fromStdString(s.host)).arg(s.effectivePort())));
                table->setItem(i, 5, new QTableWidgetItem(QString::fromStdString(s.username)));
            }
            table->resizeColumnsToContents();
            statusLbl->setText(QStringLiteral("Found %1 connection(s). Note: saved passwords from DC/FileZilla/WinSCP are encrypted by those apps and will be prompted once on first connect (or stored in KWallet).")
                                   .arg(loaded.size()));
        };

        auto doLoad = [&]() {
            const std::string p = utf::trim(pathEdit->text().toStdString());
            if (p.empty()) {
                loaded.clear();
                refreshTable();
                statusLbl->setText(QStringLiteral("Select a file to import."));
                return;
            }
            int idx = srcCombo->currentData().toInt();
            if (idx == 0)      loaded = Importer::importDoubleCommanderFtpIni(p);
            else if (idx == 1) loaded = Importer::importFileZillaXml(p);
            else               loaded = Importer::importWinScpIni(p);
            refreshTable();
        };

        auto updateAutoPath = [&]() {
            int idx = srcCombo->currentData().toInt();
            if (idx == 0) {
                pathEdit->setText(QString::fromStdString(Importer::detectDoubleCommanderFtpIni()));
            } else if (idx == 1) {
                pathEdit->setText(QString::fromStdString(Importer::detectFileZillaXml()));
            } else {
                pathEdit->clear();
            }
            if (!pathEdit->text().isEmpty()) doLoad();
        };

        QObject::connect(srcCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), &dlg, [&](int) {
            updateAutoPath();
        });
        QObject::connect(loadBtn, &QPushButton::clicked, &dlg, doLoad);
        QObject::connect(browseBtn, &QPushButton::clicked, &dlg, [&]() {
            QString picked = QFileDialog::getOpenFileName(&dlg, QStringLiteral("Select Configuration File"),
                                                          pathEdit->text());
            if (!picked.isEmpty()) {
                pathEdit->setText(picked);
                doLoad();
            }
        });

        auto* btnRow = new QHBoxLayout();
        auto* selAllBtn = new QPushButton(QStringLiteral("Select All"), &dlg);
        auto* selNoneBtn = new QPushButton(QStringLiteral("Select None"), &dlg);
        QObject::connect(selAllBtn, &QPushButton::clicked, &dlg, [&]() {
            for (int r = 0; r < table->rowCount(); ++r) table->item(r, 0)->setCheckState(Qt::Checked);
        });
        QObject::connect(selNoneBtn, &QPushButton::clicked, &dlg, [&]() {
            for (int r = 0; r < table->rowCount(); ++r) table->item(r, 0)->setCheckState(Qt::Unchecked);
        });
        btnRow->addWidget(selAllBtn);
        btnRow->addWidget(selNoneBtn);
        btnRow->addStretch();

        auto* importBtn = new QPushButton(QStringLiteral("Import Selected"), &dlg);
        importBtn->setDefault(true);
        auto* cancelBtn = new QPushButton(QStringLiteral("Cancel"), &dlg);
        btnRow->addWidget(importBtn);
        btnRow->addWidget(cancelBtn);
        lay->addLayout(btnRow);

        int importedCount = 0;
        QObject::connect(importBtn, &QPushButton::clicked, &dlg, [&]() {
            std::string prefix = utf::trim(targetFolderEdit->text().toStdString());
            for (int r = 0; r < table->rowCount() && r < static_cast<int>(loaded.size()); ++r) {
                if (table->item(r, 0)->checkState() != Qt::Checked) continue;
                SiteProfile p = loaded[static_cast<size_t>(r)].profile;
                if (!prefix.empty()) {
                    p.folder = p.folder.empty() ? prefix : (prefix + "/" + p.folder);
                }
                p.id = p.fullVirtualPath();
                SiteConfig::instance().upsertSite(p);
                ++importedCount;
            }
            if (importedCount > 0) {
                SiteConfig::instance().save();
                QMessageBox::information(&dlg, QStringLiteral("dc-sftp — Import"),
                                         QStringLiteral("Imported %1 connection(s). Refresh panel (Ctrl+R) to see them.")
                                             .arg(importedCount));
                dlg.accept();
            } else {
                QMessageBox::information(&dlg, QStringLiteral("dc-sftp — Import"),
                                         QStringLiteral("No connections selected."));
            }
        });
        QObject::connect(cancelBtn, &QPushButton::clicked, &dlg, &QDialog::reject);

        updateAutoPath();
        dlg.exec();
        return importedCount;
    });
#else
    return 0;
#endif
}

SearchDialogResult showRemoteSearchDialog(const SiteProfile& site,
                                          const std::string& startRemoteDir,
                                          const std::string& initialPattern) {
#ifdef DCSFTP_HAVE_QT6
    return runOnGuiThread([&]() -> SearchDialogResult {
        SearchDialogResult res;

        QDialog dlg(activeParentWindow());
        configureModalDialog(dlg);
        dlg.setWindowTitle(QStringLiteral("dc-sftp — Find Files on %1")
                               .arg(QString::fromStdString(site.fullVirtualPath())));
        dlg.setMinimumSize(780, 520);

        auto* lay = new QVBoxLayout(&dlg);
        auto* form = new QGridLayout();

        auto* dirEdit = new QLineEdit(QString::fromStdString(startRemoteDir.empty() ? "/" : startRemoteDir), &dlg);
        auto* nameEdit = new QLineEdit(QString::fromStdString(initialPattern.empty() ? "*" : initialPattern), &dlg);
        nameEdit->setPlaceholderText(QStringLiteral("e.g. *.conf, *nginx*, docker*"));

        auto* contentEdit = new QLineEdit(&dlg);
        const bool isSsh = (site.protocol == Protocol::Sftp || site.protocol == Protocol::Scp);
        contentEdit->setEnabled(isSsh);
        contentEdit->setPlaceholderText(isSsh
            ? QStringLiteral("Optional text inside files (fast server-side grep -rnI)")
            : QStringLiteral("Content grep requires SFTP/SCP"));

        auto* caseChk = new QCheckBox(QStringLiteral("Case sensitive"), &dlg);
        auto* depthSpin = new QSpinBox(&dlg);
        depthSpin->setRange(0, 64);
        depthSpin->setValue(16);
        depthSpin->setSpecialValueText(QStringLiteral("Unlimited"));

        auto* searchBtn = new QPushButton(QStringLiteral("Search"), &dlg);
        searchBtn->setDefault(true);
        auto* stopBtn = new QPushButton(QStringLiteral("Stop"), &dlg);
        stopBtn->setEnabled(false);

        form->addWidget(new QLabel(QStringLiteral("Start directory:"), &dlg), 0, 0);
        form->addWidget(dirEdit, 0, 1, 1, 3);
        form->addWidget(searchBtn, 0, 4);

        form->addWidget(new QLabel(QStringLiteral("File name:"), &dlg), 1, 0);
        form->addWidget(nameEdit, 1, 1);
        form->addWidget(new QLabel(QStringLiteral("Max depth:"), &dlg), 1, 2);
        form->addWidget(depthSpin, 1, 3);
        form->addWidget(stopBtn, 1, 4);

        form->addWidget(new QLabel(QStringLiteral("Find text:"), &dlg), 2, 0);
        form->addWidget(contentEdit, 2, 1, 1, 2);
        form->addWidget(caseChk, 2, 3, 1, 2);
        lay->addLayout(form);

        auto* table = new QTableWidget(0, 4, &dlg);
        table->setHorizontalHeaderLabels({
            QStringLiteral("Name"), QStringLiteral("Remote Path"),
            QStringLiteral("Size"), QStringLiteral("Match")
        });
        table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
        table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
        table->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Interactive);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        lay->addWidget(table, 1);

        auto* statusLbl = new QLabel(
            isSsh ? QStringLiteral("Ready (uses fast server-side find/grep over SSH).")
                  : QStringLiteral("Ready (uses recursive FTP scan)."), &dlg);
        lay->addWidget(statusLbl);

        auto* btnRow = new QHBoxLayout();
        auto* goBtn = new QPushButton(QStringLiteral("Go to Directory"), &dlg);
        auto* editBtn = new QPushButton(QStringLiteral("Edit File"), &dlg);
        auto* propBtn = new QPushButton(QStringLiteral("Properties / chmod"), &dlg);
        auto* sshBtn = new QPushButton(QStringLiteral("Open SSH Here"), &dlg);
        sshBtn->setEnabled(isSsh);
        auto* copyBtn = new QPushButton(QStringLiteral("Copy Path"), &dlg);
        auto* closeBtn = new QPushButton(QStringLiteral("Close"), &dlg);
        btnRow->addWidget(goBtn);
        btnRow->addWidget(editBtn);
        btnRow->addWidget(propBtn);
        btnRow->addWidget(sshBtn);
        btnRow->addWidget(copyBtn);
        btnRow->addStretch();
        btnRow->addWidget(closeBtn);
        lay->addLayout(btnRow);

        auto cancelFlag = std::make_shared<std::atomic<bool>>(false);
        std::atomic<bool> searchBusy{false};
        BusyCloseGuard searchCloseGuard(searchBusy, &dlg);
        dlg.installEventFilter(&searchCloseGuard);
        std::thread worker;

        auto stopWorker = [&]() {
            cancelFlag->store(true);
            if (worker.joinable()) worker.join();
            searchBusy.store(false);
        };

        auto selectedHitDir = [&]() -> std::string {
            int row = table->currentRow();
            if (row < 0) return {};
            auto* nameIt = table->item(row, 0);
            auto* pathIt = table->item(row, 1);
            if (!nameIt || !pathIt) return {};
            QString fullPath = pathIt->text();
            bool isDir = nameIt->data(Qt::UserRole).toBool();
            std::string fp = fullPath.toStdString();
            return isDir ? fp : utf::parentRemotePath(fp);
        };

        auto startSearch = [&]() {
            stopWorker();
            table->setRowCount(0);
            cancelFlag->store(false);
            searchBusy.store(true);
            searchBtn->setEnabled(false);
            stopBtn->setEnabled(true);
            closeBtn->setEnabled(false);

            SearchQuery q;
            q.baseDir        = utf::trim(dirEdit->text().toStdString());
            q.namePattern    = utf::trim(nameEdit->text().toStdString());
            q.contentPattern = contentEdit->text().toStdString();
            q.caseSensitive  = caseChk->isChecked();
            q.maxDepth       = depthSpin->value();
            q.maxResults     = 2000;
            if (q.baseDir.empty()) q.baseDir = "/";
            if (q.namePattern.empty()) q.namePattern = "*";

            statusLbl->setText(QStringLiteral("Searching..."));

            worker = std::thread([site, q, cancelFlag, &searchBusy, &dlg, table, statusLbl, searchBtn, stopBtn, closeBtn]() {
                int totalHits = 0;
                auto r = SessionManager::instance().searchRemote(
                    site, q,
                    [&](const SearchHit& hit) -> bool {
                        ++totalHits;
                        SearchHit copy = hit;
                        QMetaObject::invokeMethod(&dlg, [table, copy]() {
                            int row = table->rowCount();
                            table->insertRow(row);
                            auto* nameItem = new QTableWidgetItem(
                                QString::fromStdString(copy.isDir ? ("[" + copy.name + "]") : copy.name));
                            nameItem->setData(Qt::UserRole, copy.isDir);
                            table->setItem(row, 0, nameItem);
                            table->setItem(row, 1, new QTableWidgetItem(QString::fromStdString(copy.fullPath)));
                            table->setItem(row, 2, new QTableWidgetItem(
                                copy.isDir ? QStringLiteral("<DIR>") : QString::number(copy.size)));
                            table->setItem(row, 3, new QTableWidgetItem(QString::fromStdString(copy.matchedLine)));
                        }, Qt::QueuedConnection);
                        return !cancelFlag->load();
                    },
                    [&](const std::string& st) {
                        QString qs = QString::fromStdString(st);
                        QMetaObject::invokeMethod(&dlg, [statusLbl, qs]() {
                            statusLbl->setText(qs);
                        }, Qt::QueuedConnection);
                    },
                    *cancelFlag);

                searchBusy.store(false);
                QString finalMsg = r.ok()
                    ? QStringLiteral("Done — found %1 item(s).").arg(totalHits)
                    : QStringLiteral("%1 (%2 item(s) found).").arg(QString::fromStdString(r.error)).arg(totalHits);
                QMetaObject::invokeMethod(&dlg, [statusLbl, searchBtn, stopBtn, closeBtn, finalMsg]() {
                    statusLbl->setText(finalMsg);
                    searchBtn->setEnabled(true);
                    stopBtn->setEnabled(false);
                    closeBtn->setEnabled(true);
                }, Qt::QueuedConnection);
            });
        };

        QObject::connect(searchBtn, &QPushButton::clicked, &dlg, startSearch);
        QObject::connect(stopBtn, &QPushButton::clicked, &dlg, [&]() {
            cancelFlag->store(true);
            statusLbl->setText(QStringLiteral("Stopping..."));
        });

        auto jumpSelected = [&]() {
            std::string dir = selectedHitDir();
            if (dir.empty()) return;
            res.navigate = true;
            res.targetRemoteDir = dir;
            dlg.accept();
        };

        QObject::connect(goBtn, &QPushButton::clicked, &dlg, jumpSelected);
        QObject::connect(table, &QTableWidget::cellDoubleClicked, &dlg, [&](int, int) { jumpSelected(); });

        QObject::connect(editBtn, &QPushButton::clicked, &dlg, [&]() {
            int row = table->currentRow();
            if (row < 0) return;
            if (table->item(row, 0)->data(Qt::UserRole).toBool()) {
                QMessageBox::information(&dlg, QStringLiteral("dc-sftp"),
                                         QStringLiteral("Selected item is a directory."));
                return;
            }
            const std::string fullPath = table->item(row, 1)->text().toStdString();
            std::string content;
            auto rd = SessionManager::instance().readRemoteFileToString(site, fullPath, content);
            if (!rd.ok()) {
                QMessageBox::critical(&dlg, QStringLiteral("Read Failed"),
                                      QString::fromStdString(rd.error));
                return;
            }
            QDialog edDlg(activeParentWindow());
            configureModalDialog(edDlg);
            edDlg.setWindowTitle(QStringLiteral("dc-sftp — Edit %1").arg(QString::fromStdString(fullPath)));
            edDlg.setMinimumSize(720, 520);
            auto* edLay = new QVBoxLayout(&edDlg);
            auto* textEdit = new QPlainTextEdit(&edDlg);
            textEdit->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
            textEdit->setPlainText(QString::fromUtf8(content.data(), static_cast<qsizetype>(content.size())));
            edLay->addWidget(textEdit, 1);
            auto* edBox = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, &edDlg);
            edLay->addWidget(edBox);
            QObject::connect(edBox, &QDialogButtonBox::accepted, &edDlg, [&]() {
                std::string updated = textEdit->toPlainText().toStdString();
                auto wr = SessionManager::instance().createRemoteFile(site, fullPath, updated);
                if (!wr.ok()) {
                    QMessageBox::critical(&edDlg, QStringLiteral("Save Failed"),
                                          QString::fromStdString(wr.error));
                    return;
                }
                edDlg.accept();
            });
            QObject::connect(edBox, &QDialogButtonBox::rejected, &edDlg, &QDialog::reject);
            edDlg.exec();
        });

        QObject::connect(propBtn, &QPushButton::clicked, &dlg, [&]() {
            int row = table->currentRow();
            if (row < 0) return;
            std::string fullPath = table->item(row, 1)->text().toStdString();
            RemoteEntry entry;
            SessionManager::ClientLease lease;
            if (SessionManager::instance().acquire(site, lease).ok()) {
                lease->stat(fullPath, entry);
            }
            if (entry.name.empty()) entry.name = utf::baseNameRemote(fullPath);
            auto pr = showRemotePropertiesDialog(site, fullPath, entry);
            if (pr.chmodApplied && lease) {
                auto cr = lease->chmod(fullPath, pr.newMode);
                if (cr.ok()) {
                    SessionManager::instance().invalidateDirCache(
                        site.fullVirtualPath(), utf::parentRemotePath(fullPath));
                } else {
                    QMessageBox::critical(&dlg, QStringLiteral("chmod Failed"),
                                          QString::fromStdString(cr.error));
                }
            }
        });

        QObject::connect(sshBtn, &QPushButton::clicked, &dlg, [&]() {
            std::string dir = selectedHitDir();
            if (dir.empty()) dir = utf::trim(dirEdit->text().toStdString());
            SessionManager::instance().launchSshTerminal(site, dir);
        });
        QObject::connect(copyBtn, &QPushButton::clicked, &dlg, [&]() {
            int row = table->currentRow();
            if (row >= 0) {
                QApplication::clipboard()->setText(table->item(row, 1)->text());
            }
        });
        QObject::connect(closeBtn, &QPushButton::clicked, &dlg, &QDialog::reject);

        // If user already supplied a specific pattern (e.g. `find *.conf`), kick off immediately!
        if (!initialPattern.empty() && initialPattern != "*") {
            QMetaObject::invokeMethod(&dlg, startSearch, Qt::QueuedConnection);
        }

        nameEdit->setFocus();
        nameEdit->selectAll();
        dlg.exec();
        stopWorker();
        return res;
    });
#else
    (void)site; (void)startRemoteDir; (void)initialPattern;
    return SearchDialogResult{};
#endif
}

CreateFileResult showCreateFileDialog(const SiteProfile& site,
                                      const std::string& remoteDir,
                                      const std::string& initialName) {
#ifdef DCSFTP_HAVE_QT6
    return runOnGuiThread([&]() -> CreateFileResult {
        CreateFileResult res;

        QDialog dlg(activeParentWindow());
        configureModalDialog(dlg);
        dlg.setWindowTitle(QStringLiteral("dc-sftp — Create New File in %1:%2")
                               .arg(QString::fromStdString(site.name))
                               .arg(QString::fromStdString(remoteDir)));
        dlg.setMinimumSize(560, 400);

        auto* lay = new QVBoxLayout(&dlg);
        auto* form = new QFormLayout();

        auto* nameEdit = new QLineEdit(QString::fromStdString(initialName), &dlg);
        nameEdit->setPlaceholderText(QStringLiteral("e.g. docker-compose.yml or notes.txt"));
        form->addRow(QStringLiteral("File name:"), nameEdit);

        auto* eolCombo = new QComboBox(&dlg);
        eolCombo->addItem(QStringLiteral("LF (Unix / Linux)"), 0);
        eolCombo->addItem(QStringLiteral("CRLF (Windows)"), 1);
        form->addRow(QStringLiteral("Line endings:"), eolCombo);
        lay->addLayout(form);

        lay->addWidget(new QLabel(QStringLiteral("Initial content (optional — leave empty for 0-byte file, or write now):"), &dlg));
        auto* editor = new QPlainTextEdit(&dlg);
        editor->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        lay->addWidget(editor, 1);

        auto* box = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, &dlg);
        lay->addWidget(box);

        QObject::connect(box, &QDialogButtonBox::accepted, &dlg, [&]() {
            std::string fname = utf::trim(nameEdit->text().toStdString());
            if (fname.empty()) {
                QMessageBox::warning(&dlg, QStringLiteral("Invalid Name"),
                                     QStringLiteral("Please enter a file name."));
                return;
            }
            std::string fullPath = (fname[0] == '/')
                ? fname
                : utf::joinRemotePath(remoteDir, fname);

            std::string content = editor->toPlainText().toStdString();
            if (eolCombo->currentData().toInt() == 1 && !content.empty()) {
                std::string crlf;
                crlf.reserve(content.size() + 64);
                for (size_t i = 0; i < content.size(); ++i) {
                    if (content[i] == '\n' && (i == 0 || content[i - 1] != '\r')) {
                        crlf.push_back('\r');
                    }
                    crlf.push_back(content[i]);
                }
                content.swap(crlf);
            }

            auto r = SessionManager::instance().createRemoteFile(site, fullPath, content);
            if (!r.ok()) {
                QMessageBox::critical(&dlg, QStringLiteral("Create File Failed"),
                                      QString::fromStdString(r.error));
                return;
            }
            res.created = true;
            res.fullRemotePath = fullPath;
            dlg.accept();
        });
        QObject::connect(box, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);

        nameEdit->setFocus();
        dlg.exec();
        return res;
    });
#else
    (void)site; (void)remoteDir; (void)initialName;
    return CreateFileResult{};
#endif
}

bool showGlobalSettingsDialog() {
#ifdef DCSFTP_HAVE_QT6
    return runOnGuiThread([&]() -> bool {
        GlobalSettings s = SiteConfig::instance().settings();
        const std::string detectedTerm = SiteConfig::detectTerminalBinary();

        QDialog dlg(activeParentWindow());
        configureModalDialog(dlg);
        dlg.setWindowTitle(QStringLiteral("dc-sftp — Settings"));
        dlg.setMinimumWidth(520);

        auto* lay = new QVBoxLayout(&dlg);
        auto* form = new QFormLayout();

        auto* termEdit = new QLineEdit(QString::fromStdString(s.terminalCommand), &dlg);
        termEdit->setPlaceholderText(
            QStringLiteral("Auto-detected: %1").arg(QString::fromStdString(detectedTerm)));
        form->addRow(QStringLiteral("SSH Terminal emulator:"), termEdit);

        auto* sshCfgChk = new QCheckBox(QStringLiteral("Show ~/.ssh/config hosts under _ssh_config folder"), &dlg);
        sshCfgChk->setChecked(s.showSshConfigFolder);
        form->addRow(QString(), sshCfgChk);

        auto* toolsEntryChk = new QCheckBox(QStringLiteral("Show [!dc-sftp tools] folder at top of remote directories"), &dlg);
        toolsEntryChk->setChecked(s.showRemoteToolsEntry);
        form->addRow(QString(), toolsEntryChk);

        auto* driveBarChk = new QCheckBox(
            QStringLiteral("Show active connection buttons (0, 1...) on DC drive bar"), &dlg);
        driveBarChk->setChecked(s.registerDriveBarConnections);
        form->addRow(QString(), driveBarChk);

        auto* autoKeyChk = new QCheckBox(QStringLiteral("Auto-accept unknown SSH host keys on first connect"), &dlg);
        autoKeyChk->setChecked(s.autoAcceptNewHostKeys);
        form->addRow(QString(), autoKeyChk);

        auto* dirCacheSpin = new QSpinBox(&dlg);
        dirCacheSpin->setRange(0, 600);
        dirCacheSpin->setSuffix(QStringLiteral(" s (0 = disabled)"));
        dirCacheSpin->setValue(s.dirCacheTtlSec);
        form->addRow(QStringLiteral("Directory cache TTL:"), dirCacheSpin);

        auto* passTtlSpin = new QSpinBox(&dlg);
        passTtlSpin->setRange(0, 86400);
        passTtlSpin->setSuffix(QStringLiteral(" s"));
        passTtlSpin->setValue(s.passwordCacheTtlSec);
        form->addRow(QStringLiteral("RAM password cache TTL:"), passTtlSpin);

        auto* pipeSpin = new QSpinBox(&dlg);
        pipeSpin->setRange(1, 64);
        pipeSpin->setValue(s.sftpPipelineRequests);
        form->addRow(QStringLiteral("SFTP AIO pipeline depth:"), pipeSpin);

        auto* chunkSpin = new QSpinBox(&dlg);
        chunkSpin->setRange(16, 512);
        chunkSpin->setSingleStep(16);
        chunkSpin->setSuffix(QStringLiteral(" KiB"));
        chunkSpin->setValue(s.sftpChunkSizeKb);
        form->addRow(QStringLiteral("SFTP chunk size:"), chunkSpin);

        lay->addLayout(form);

        auto* infoLbl = new QLabel(
            QStringLiteral("Config file: %1\n\nCommand line shortcuts inside any remote folder:\n"
                           "  ssh            — open SSH terminal in current remote folder\n"
                           "  find [pattern] — search files & content (Alt+F7 replacement)\n"
                           "  new [name]     — create & edit new remote file (Shift+F4 replacement)\n"
                           "  touch <name>   — create empty remote file immediately\n"
                           "  chmod 755 file — change POSIX permissions\n"
                           "  ln target link — create symlink (SFTP/SCP)")
                .arg(QString::fromStdString(SiteConfig::instance().configPath())),
            &dlg);
        infoLbl->setWordWrap(true);
        lay->addWidget(infoLbl);

        auto* btnRow = new QHBoxLayout();
        auto* importBtn = new QPushButton(QStringLiteral("Import Connections..."), &dlg);
        QObject::connect(importBtn, &QPushButton::clicked, &dlg, [&]() {
            showImportConnectionsDialog();
        });
        btnRow->addWidget(importBtn);

        auto* clearPassBtn = new QPushButton(QStringLiteral("Clear RAM Passwords"), &dlg);
        QObject::connect(clearPassBtn, &QPushButton::clicked, &dlg, [&]() {
            size_t n = PasswordStore::instance().clearRamCache();
            QMessageBox::information(&dlg, QStringLiteral("dc-sftp"),
                                     QStringLiteral("Cleared %1 cached password(s) from RAM.").arg(n));
        });
        btnRow->addWidget(clearPassBtn);
        btnRow->addStretch();

        auto* box = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, &dlg);
        btnRow->addWidget(box);
        lay->addLayout(btnRow);

        bool saved = false;
        QObject::connect(box, &QDialogButtonBox::accepted, &dlg, [&]() {
            s.terminalCommand       = utf::trim(termEdit->text().toStdString());
            s.showSshConfigFolder   = sshCfgChk->isChecked();
            s.showRemoteToolsEntry  = toolsEntryChk->isChecked();
            s.registerDriveBarConnections = driveBarChk->isChecked();
            s.autoAcceptNewHostKeys = autoKeyChk->isChecked();
            s.dirCacheTtlSec        = dirCacheSpin->value();
            s.passwordCacheTtlSec   = passTtlSpin->value();
            s.sftpPipelineRequests  = pipeSpin->value();
            s.sftpChunkSizeKb       = chunkSpin->value();
            SiteConfig::instance().setSettings(s);
            SiteConfig::instance().save();
            saved = true;
            dlg.accept();
        });
        QObject::connect(box, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);

        dlg.exec();
        return saved;
    });
#else
    return false;
#endif
}

PasswordPromptResult showPasswordPromptDialog(const SiteProfile& site,
                                              const std::string& promptText,
                                              bool askUsername) {
#ifdef DCSFTP_HAVE_QT6
    return runOnGuiThread([&]() -> PasswordPromptResult {
        PasswordPromptResult res;
        res.username = site.username;

        QDialog dlg(activeParentWindow());
        configureModalDialog(dlg);
        dlg.setWindowTitle(QStringLiteral("dc-sftp — %1").arg(QString::fromStdString(site.name)));
        dlg.setMinimumWidth(400);

        auto* lay = new QVBoxLayout(&dlg);
        auto* lbl = new QLabel(QString::fromStdString(promptText), &dlg);
        lbl->setWordWrap(true);
        lay->addWidget(lbl);

        auto* form = new QFormLayout();
        QLineEdit* userEdit = nullptr;
        if (askUsername) {
            userEdit = new QLineEdit(QString::fromStdString(site.username), &dlg);
            form->addRow(QStringLiteral("Username:"), userEdit);
        }

        auto* passRow = new QHBoxLayout();
        auto* passEdit = new QLineEdit(&dlg);
        passEdit->setEchoMode(QLineEdit::Password);
        auto* showChk = new QCheckBox(QStringLiteral("Show"), &dlg);
        QObject::connect(showChk, &QCheckBox::toggled, passEdit, [passEdit](bool on) {
            passEdit->setEchoMode(on ? QLineEdit::Normal : QLineEdit::Password);
        });
        passRow->addWidget(passEdit, 1);
        passRow->addWidget(showChk);
        form->addRow(QStringLiteral("Password:"), passRow);
        lay->addLayout(form);

        auto* rememberChk = new QCheckBox(
            QStringLiteral("Remember password (KWallet / encrypted vault)"), &dlg);
        rememberChk->setChecked(site.savePasswordInKeyring || site.fromSshConfig);
        lay->addWidget(rememberChk);

        auto* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
        lay->addWidget(box);

        QObject::connect(box, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
        QObject::connect(box, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);

        passEdit->setFocus();
        if (dlg.exec() == QDialog::Accepted) {
            res.accepted = true;
            if (userEdit) res.username = utf::trim(userEdit->text().toStdString());
            res.password = passEdit->text().toStdString();
            res.rememberInKeyring = rememberChk->isChecked();
        }
        passEdit->clear();
        return res;
    });
#else
    (void)site; (void)promptText; (void)askUsername;
    return PasswordPromptResult{};
#endif
}

bool showHostKeyVerifyDialog(const HostKeyVerifyInfo& info) {
    if (!info.keyChanged && SiteConfig::instance().settings().autoAcceptNewHostKeys) {
        return true;
    }
#ifdef DCSFTP_HAVE_QT6
    return runOnGuiThread([&]() -> bool {
        QMessageBox msg(activeParentWindow());
        msg.setWindowModality(Qt::ApplicationModal);
        msg.setWindowTitle(QStringLiteral("dc-sftp — SSH Host Key Verification"));
        if (info.keyChanged) {
            msg.setIcon(QMessageBox::Warning);
            msg.setText(QStringLiteral("WARNING: The SSH host key for %1:%2 has CHANGED!")
                            .arg(QString::fromStdString(info.host))
                            .arg(info.port));
            msg.setInformativeText(
                QStringLiteral("Key type: %1\nSHA256: %2\n\nThis could indicate a server reinstall or a man-in-the-middle attack.\nConnect anyway?")
                    .arg(QString::fromStdString(info.keyType))
                    .arg(QString::fromStdString(info.fingerprintSha256)));
        } else {
            msg.setIcon(QMessageBox::Question);
            msg.setText(QStringLiteral("The authenticity of host '%1:%2' can't be established.")
                            .arg(QString::fromStdString(info.host))
                            .arg(info.port));
            msg.setInformativeText(
                QStringLiteral("Key type: %1\nSHA256: %2\n\nTrust this host and save to ~/.ssh/known_hosts?")
                    .arg(QString::fromStdString(info.keyType))
                    .arg(QString::fromStdString(info.fingerprintSha256)));
        }
        msg.setStandardButtons(QMessageBox::Yes | QMessageBox::No);
        msg.setDefaultButton(info.keyChanged ? QMessageBox::No : QMessageBox::Yes);
        return msg.exec() == QMessageBox::Yes;
    });
#else
    return false;
#endif
}

PropertiesResult showRemotePropertiesDialog(const SiteProfile& site,
                                            const std::string& remotePath,
                                            const RemoteEntry& entry) {
#ifdef DCSFTP_HAVE_QT6
    return runOnGuiThread([&]() -> PropertiesResult {
        PropertiesResult res;
        const std::string folderDir = entry.isDir ? remotePath : utf::parentRemotePath(remotePath);

        QDialog dlg(activeParentWindow());
        configureModalDialog(dlg);
        dlg.setWindowTitle(QStringLiteral("Properties — %1").arg(QString::fromStdString(entry.name)));
        dlg.setMinimumWidth(480);

        auto* lay = new QVBoxLayout(&dlg);
        auto* infoForm = new QFormLayout();
        infoForm->addRow(QStringLiteral("Remote path:"), new QLabel(QString::fromStdString(remotePath), &dlg));
        infoForm->addRow(QStringLiteral("Server:"), new QLabel(
            QStringLiteral("%1 (%2)").arg(QString::fromStdString(site.fullVirtualPath()))
                                     .arg(QString::fromUtf8(protocolDisplayName(site.protocol))), &dlg));
        infoForm->addRow(QStringLiteral("Type:"), new QLabel(
            entry.isSymlink ? QStringLiteral("Symbolic link") :
            (entry.isDir ? QStringLiteral("Directory") : QStringLiteral("Regular file")), &dlg));
        if (!entry.isDir) {
            infoForm->addRow(QStringLiteral("Size:"), new QLabel(formatBytesHuman(entry.size), &dlg));
        }
        if (!entry.owner.empty() || !entry.group.empty()) {
            infoForm->addRow(QStringLiteral("Owner / Group:"),
                             new QLabel(QString::fromStdString(entry.owner + " : " + entry.group), &dlg));
        }
        if (!entry.linkTarget.empty()) {
            infoForm->addRow(QStringLiteral("Link target:"),
                             new QLabel(QString::fromStdString(entry.linkTarget), &dlg));
        }
        lay->addLayout(infoForm);

        // Permissions grid
        auto* permGroup = new QGroupBox(QStringLiteral("POSIX Permissions (chmod)"), &dlg);
        auto* grid = new QGridLayout(permGroup);
        grid->addWidget(new QLabel(QStringLiteral("Read"), permGroup), 0, 1);
        grid->addWidget(new QLabel(QStringLiteral("Write"), permGroup), 0, 2);
        grid->addWidget(new QLabel(QStringLiteral("Execute"), permGroup), 0, 3);

        const uint32_t initPerm = entry.unixMode & 0777u;
        const char* rowNames[3] = {"Owner", "Group", "Other"};
        const uint32_t bits[3][3] = {
            {0400, 0200, 0100},
            {0040, 0020, 0010},
            {0004, 0002, 0001}
        };
        QCheckBox* chks[3][3] = {};
        for (int r = 0; r < 3; ++r) {
            grid->addWidget(new QLabel(QString::fromUtf8(rowNames[r]), permGroup), r + 1, 0);
            for (int c = 0; c < 3; ++c) {
                chks[r][c] = new QCheckBox(permGroup);
                chks[r][c]->setChecked((initPerm & bits[r][c]) != 0);
                grid->addWidget(chks[r][c], r + 1, c + 1);
            }
        }

        auto* octEdit = new QLineEdit(permGroup);
        char octBuf[16];
        std::snprintf(octBuf, sizeof(octBuf), "%04o", entry.unixMode & 07777u);
        octEdit->setText(QString::fromUtf8(octBuf));
        octEdit->setMaximumWidth(80);
        grid->addWidget(new QLabel(QStringLiteral("Octal:"), permGroup), 4, 0);
        grid->addWidget(octEdit, 4, 1, 1, 2);

        auto syncChecksToOct = [&]() {
            uint32_t m = entry.unixMode & 07000u;
            for (int r = 0; r < 3; ++r) {
                for (int c = 0; c < 3; ++c) {
                    if (chks[r][c]->isChecked()) m |= bits[r][c];
                }
            }
            char b[16];
            std::snprintf(b, sizeof(b), "%04o", m);
            octEdit->setText(QString::fromUtf8(b));
        };
        for (int r = 0; r < 3; ++r) {
            for (int c = 0; c < 3; ++c) {
                QObject::connect(chks[r][c], &QCheckBox::toggled, &dlg, [&](bool) { syncChecksToOct(); });
            }
        }
        lay->addWidget(permGroup);

        // Quick tools row (SSH, Search, New File)
        auto* toolsRow = new QHBoxLayout();
        if (site.protocol == Protocol::Sftp || site.protocol == Protocol::Scp) {
            auto* sshBtn = new QPushButton(QStringLiteral("Open SSH Here"), &dlg);
            toolsRow->addWidget(sshBtn);
            QObject::connect(sshBtn, &QPushButton::clicked, &dlg, [&]() {
                res.openSsh = true;
                SessionManager::instance().launchSshTerminal(site, folderDir);
            });
        }
        auto* searchBtn = new QPushButton(QStringLiteral("Search Files..."), &dlg);
        QObject::connect(searchBtn, &QPushButton::clicked, &dlg, [&]() {
            auto sr = showRemoteSearchDialog(site, folderDir);
            if (sr.navigate && !sr.targetRemoteDir.empty()) {
                res.navigateToRemoteDir = sr.targetRemoteDir;
                dlg.accept();
            }
        });
        toolsRow->addWidget(searchBtn);

        auto* newFileBtn = new QPushButton(QStringLiteral("New File..."), &dlg);
        QObject::connect(newFileBtn, &QPushButton::clicked, &dlg, [&]() {
            showCreateFileDialog(site, folderDir);
        });
        toolsRow->addWidget(newFileBtn);
        toolsRow->addStretch();
        lay->addLayout(toolsRow);

        auto* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
        lay->addWidget(box);

        QObject::connect(box, &QDialogButtonBox::accepted, &dlg, [&]() {
            bool ok = false;
            uint32_t newMode = octEdit->text().trimmed().toUInt(&ok, 8);
            if (ok && (newMode & 07777u) != (entry.unixMode & 07777u)) {
                res.chmodApplied = true;
                res.newMode = newMode & 07777u;
            }
            dlg.accept();
        });
        QObject::connect(box, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);

        dlg.exec();
        return res;
    });
#else
    (void)site; (void)remotePath; (void)entry;
    return PropertiesResult{};
#endif
}

bool showCreateSymlinkDialog(const SiteProfile& site, const std::string& remoteDir) {
#ifdef DCSFTP_HAVE_QT6
    return runOnGuiThread([&]() -> bool {
        const std::string dir = remoteDir.empty() ? "/" : remoteDir;
        bool ok1 = false;
        QString target = QInputDialog::getText(
            activeParentWindow(), QStringLiteral("Create Symlink"),
            QStringLiteral("Link target (existing file or directory):"),
            QLineEdit::Normal, QString(), &ok1);
        if (!ok1 || target.trimmed().isEmpty()) return false;

        bool ok2 = false;
        QString linkName = QInputDialog::getText(
            activeParentWindow(), QStringLiteral("Create Symlink"),
            QStringLiteral("New symlink name in %1:").arg(QString::fromStdString(dir)),
            QLineEdit::Normal, QString(), &ok2);
        if (!ok2 || linkName.trimmed().isEmpty()) return false;

        std::string ln = utf::trim(linkName.toStdString());
        std::string fullLink = (ln[0] == '/') ? ln : utf::joinRemotePath(dir, ln);
        auto r = SessionManager::instance().createRemoteSymlink(
            site, utf::trim(target.toStdString()), fullLink);
        if (!r.ok()) {
            QMessageBox::critical(activeParentWindow(), QStringLiteral("Symlink Failed"),
                                  QString::fromStdString(r.error));
            return false;
        }
        return true;
    });
#else
    (void)site; (void)remoteDir;
    return false;
#endif
}

void showRunRawCommandDialog(const SiteProfile& site, const std::string& remoteDir) {
#ifdef DCSFTP_HAVE_QT6
    runOnGuiThread([&]() -> int {
        const bool isSsh = (site.protocol == Protocol::Sftp || site.protocol == Protocol::Scp);
        const std::string dir = remoteDir.empty() ? "/" : remoteDir;
        bool ok = false;
        QString cmd = QInputDialog::getText(
            activeParentWindow(),
            isSsh ? QStringLiteral("Run Remote SSH Command") : QStringLiteral("Run Raw FTP Command"),
            isSsh ? QStringLiteral("Shell command (executed in %1):").arg(QString::fromStdString(dir))
                  : QStringLiteral("FTP command (e.g. STAT, SYST, SITE ...):"),
            QLineEdit::Normal, QString(), &ok);
        if (!ok || cmd.trimmed().isEmpty()) return 0;

        SessionManager::ClientLease lease;
        auto acq = SessionManager::instance().acquire(site, lease);
        if (!acq.ok()) {
            QMessageBox::critical(activeParentWindow(), QStringLiteral("dc-sftp"),
                                  QString::fromStdString(acq.error));
            return 0;
        }

        std::string fullCmd = utf::trim(cmd.toStdString());
        if (isSsh && dir != "~" && dir != "/") {
            fullCmd = "cd " + utf::shellSingleQuote(dir) + " && " + fullCmd;
        }
        std::string out;
        auto r = lease->rawCommand(fullCmd, out);
        QDialog outDlg(activeParentWindow());
        configureModalDialog(outDlg);
        outDlg.setWindowTitle(r.ok() ? QStringLiteral("Command Output") : QStringLiteral("Command Failed"));
        outDlg.setMinimumSize(620, 380);
        auto* ol = new QVBoxLayout(&outDlg);
        auto* te = new QPlainTextEdit(&outDlg);
        te->setReadOnly(true);
        te->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        te->setPlainText(QString::fromStdString(out.empty() ? (r.ok() ? "(no output)" : r.error) : out));
        ol->addWidget(te, 1);
        auto* bb = new QDialogButtonBox(QDialogButtonBox::Close, &outDlg);
        QObject::connect(bb, &QDialogButtonBox::rejected, &outDlg, &QDialog::reject);
        ol->addWidget(bb);
        outDlg.exec();
        return 0;
    });
#else
    (void)site; (void)remoteDir;
#endif
}

ToolsMenuResult showRemoteToolsMenu(const SiteProfile& site, const std::string& remoteDir) {
#ifdef DCSFTP_HAVE_QT6
    return runOnGuiThread([&]() -> ToolsMenuResult {
        ToolsMenuResult res;
        const bool isSsh = (site.protocol == Protocol::Sftp || site.protocol == Protocol::Scp);
        const std::string dir = remoteDir.empty() ? "/" : remoteDir;

        QMenu menu(activeParentWindow());
        menu.setWindowModality(Qt::ApplicationModal);

        QAction* titleAct = menu.addAction(
            QStringLiteral("dc-sftp: %1 (%2)").arg(QString::fromStdString(site.name))
                                              .arg(QString::fromStdString(dir)));
        titleAct->setEnabled(false);
        menu.addSeparator();

        QAction* sshAct = menu.addAction(QStringLiteral("Open SSH Terminal Here"));
        sshAct->setEnabled(isSsh);
        QAction* searchAct = menu.addAction(QStringLiteral("Find / Search Files..."));
        QAction* newFileAct = menu.addAction(QStringLiteral("New File..."));
        QAction* symlinkAct = menu.addAction(QStringLiteral("Create Symlink..."));
        symlinkAct->setEnabled(isSsh);
        QAction* rawCmdAct = menu.addAction(isSsh
            ? QStringLiteral("Run Remote SSH Command...")
            : QStringLiteral("Run Raw FTP Command..."));
        menu.addSeparator();
        QAction* connEditAct = menu.addAction(QStringLiteral("Connection Properties..."));
        QAction* discAct = menu.addAction(QStringLiteral("Disconnect"));

        QAction* picked = menu.exec(QCursor::pos());
        if (!picked) return res;

        if (picked == sshAct) {
            auto r = SessionManager::instance().launchSshTerminal(site, dir);
            if (!r.ok()) {
                QMessageBox::warning(activeParentWindow(), QStringLiteral("dc-sftp — SSH"),
                                     QString::fromStdString(r.error));
            }
        } else if (picked == searchAct) {
            auto sr = showRemoteSearchDialog(site, dir);
            if (sr.navigate && !sr.targetRemoteDir.empty()) {
                res.navigateToRemoteDir = sr.targetRemoteDir;
            }
        } else if (picked == newFileAct) {
            showCreateFileDialog(site, dir);
        } else if (picked == symlinkAct) {
            showCreateSymlinkDialog(site, dir);
        } else if (picked == rawCmdAct) {
            showRunRawCommandDialog(site, dir);
        } else if (picked == connEditAct) {
            const std::string oldPath = site.fullVirtualPath();
            auto ed = showSiteEditorDialog(site, false);
            if (ed.deleted) {
                SessionManager::instance().disconnectSite(oldPath, true);
                PasswordStore::instance().invalidate(site, true);
                SiteConfig::instance().removeSite(oldPath);
                SiteConfig::instance().save();
                res.disconnected = true;
            } else if (ed.saved) {
                if (!site.fromSshConfig && oldPath != ed.profile.fullVirtualPath()) {
                    SiteConfig::instance().removeSite(oldPath);
                }
                SessionManager::instance().disconnectSite(oldPath, true);
                SiteConfig::instance().upsertSite(ed.profile);
                SiteConfig::instance().save();
                if (ed.passwordChanged) {
                    if (oldPath != ed.profile.fullVirtualPath()) {
                        PasswordStore::instance().invalidate(site, true);
                    }
                    PasswordStore::instance().put(ed.profile, ed.newPassword,
                                                  ed.profile.savePasswordInKeyring);
                } else {
                    PasswordStore::instance().migrateSecret(site, ed.profile,
                                                            ed.profile.savePasswordInKeyring);
                }
            }
        } else if (picked == discAct) {
            SessionManager::instance().disconnectSite(site.fullVirtualPath(), true);
            res.disconnected = true;
        }
        return res;
    });
#else
    (void)site; (void)remoteDir;
    return ToolsMenuResult{};
#endif
}

} // namespace dcsftp
