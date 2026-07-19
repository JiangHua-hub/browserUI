#include "mainwindow.h"
#include "fingerprintlibrarydialog.h"
#include "fingerprintquality.h"
#include "ipinfo.h"
#include "localeprofile.h"

#include <QTabWidget>
#include <QWidget>
#include <QFormLayout>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGroupBox>
#include <QLabel>
#include <QLineEdit>
#include <QDoubleSpinBox>
#include <QSpinBox>
#include <QComboBox>
#include <QCheckBox>
#include <QPushButton>
#include <QPlainTextEdit>
#include <QProcess>
#include <QStatusBar>
#include <QSystemTrayIcon>
#include <QMenu>
#include <QAction>
#include <QIcon>
#include <QMessageBox>
#include <QFileDialog>
#include <QDesktopServices>
#include <QApplication>
#include <QRegularExpression>
#include <QCloseEvent>
#include <QEventLoop>
#include <QFile>
#include <QInputDialog>
#include <QHostAddress>
#include <QDateTime>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonObject>
#include <QJsonParseError>
#include <QSaveFile>
#include <QTemporaryFile>
#include <QTcpServer>
#include <QComboBox>
#include <QDir>
#include <QFileInfo>
#include <QSignalBlocker>
#include <QUrl>

#include <cmath>

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
{
    setWindowTitle(tr("Ruyi 指纹浏览器控制台"));
    resize(820, 640);

    auto *central = new QWidget(this);
    auto *root = new QVBoxLayout(central);

    m_tabs = new QTabWidget(central);
    m_tabs->addTab(buildBasicTab(),    tr("基本设置"));
    m_tabs->addTab(buildProxyTab(),    tr("代理设置"));
    m_tabs->addTab(buildHardwareTab(), tr("硬件指纹"));
    m_tabs->addTab(buildGeoLangTab(),  tr("地理与语言"));
    m_tabs->addTab(buildDiagnosticsTab(), tr("代理诊断"));
    root->addWidget(m_tabs, 1);

    auto *previewBox = new QGroupBox(tr("启动命令预览"), central);
    auto *pvLayout = new QVBoxLayout(previewBox);
    m_previewBox = new QPlainTextEdit(previewBox);
    m_previewBox->setReadOnly(true);
    m_previewBox->setMaximumHeight(120);
    pvLayout->addWidget(m_previewBox);
    root->addWidget(previewBox);

    // 搴曢儴鎿嶄綔鎸夐挳
    auto *btnRow = new QHBoxLayout;
    auto *btnSave    = new QPushButton(tr("保存指纹"), central);
    auto *btnPreview = new QPushButton(tr("刷新预览"), central);
    auto *btnLaunch  = new QPushButton(tr("启动浏览器"), central);
    btnLaunch->setStyleSheet(
        "QPushButton {"
        "  background-color: #1976D2;"
        "  color: white;"
        "  font-weight: bold;"
        "  font-size: 14px;"
        "  padding: 8px 20px;"
        "  border-radius: 4px;"
        "}"
        "QPushButton:hover {"
        "  background-color: #1565C0;"
        "}"
        "QPushButton:pressed {"
        "  background-color: #0D47A1;"
        "}");
    btnRow->addStretch();
    btnRow->addWidget(btnSave);
    btnRow->addWidget(btnPreview);
    btnRow->addWidget(btnLaunch);
    root->addLayout(btnRow);

    setCentralWidget(central);
    statusBar()->showMessage(tr("就绪"));

    connect(btnSave,    &QPushButton::clicked, this, &MainWindow::onSaveJson);
    connect(btnPreview, &QPushButton::clicked, this, &MainWindow::onPreview);
    connect(btnLaunch,  &QPushButton::clicked, this, &MainWindow::onLaunch);

    // 鐢ㄥ惎鍔ㄥ櫒鐨勫姩鎬侀粯璁よ矾寰勫洖濉埌 UI
    m_chromePathEdit->setText(QDir::toNativeSeparators(m_launcher.chromePath()));
    m_userDataEdit->setText(QDir::toNativeSeparators(m_launcher.userDataDir()));

    // 褰撳墠鎸囩汗鍦板潃鏄剧ず(鍙,涓嶅厑璁哥敤鎴锋墜鍔ㄧ紪杈?
    m_fpFileEdit->setReadOnly(true);

    // 鍒濆鍖栨椂鍔犺浇榛樿棰勮(鏃ユ湰)
    onFingerprintPresetChanged(0);

    // 浠庝笂娆″叧闂繚瀛樼殑鐘舵€佷腑鎭㈠ UI(瑕嗙洊棰勮鍊?
    loadUiState();
    loadEnvironments();
    m_config.webrtc.enable = "no";
    if (m_webrtcEnable)
        m_webrtcEnable->setChecked(false);
    onPreview();

    // 鍚姩娴佺▼瀹屾垚,鍚庣画鎿嶄綔姝ｅ父寮圭獥
    m_startingUp = false;


    setupTrayIcon();
}

QString MainWindow::getActiveConfigPath() const
{
    // 娲诲姩鎸囩汗鍥哄畾璺緞:绋嬪簭鐩綍/configs/userFingerprint.json
    return QDir(QCoreApplication::applicationDirPath())
        .filePath("configs/userFingerprint.json");
}

QString MainWindow::getProxyDiagnosticsPath() const
{
    return QDir(QCoreApplication::applicationDirPath())
        .filePath("logs/proxy-diagnostics.jsonl");
}

QString MainWindow::getEnvironmentsPath() const
{
    return QDir(QCoreApplication::applicationDirPath())
        .filePath("configs/environments.json");
}

QString MainWindow::getFingerprintPresetPath(const QString &code) const
{
    // 棰勮鎸囩汗璺緞:绋嬪簭鐩綍/fingerprints/code.json
    return QDir(QCoreApplication::applicationDirPath())
        .filePath(QString("fingerprints/%1.json").arg(code));
}
// __APPEND_MARKER__

QWidget *MainWindow::buildBasicTab()
{
    auto *w = new QWidget;
    auto *form = new QFormLayout(w);

    // 鎸囩汗棰勮涓嬫媺鑿滃崟
    auto *environmentRow = new QHBoxLayout;
    m_environmentCombo = new QComboBox(w);
    auto *btnAddEnvironment = new QPushButton(tr("新建"), w);
    auto *btnSaveEnvironment = new QPushButton(tr("保存"), w);
    auto *btnDeleteEnvironment = new QPushButton(tr("删除"), w);
    environmentRow->addWidget(m_environmentCombo, 1);
    environmentRow->addWidget(btnAddEnvironment);
    environmentRow->addWidget(btnSaveEnvironment);
    environmentRow->addWidget(btnDeleteEnvironment);
    connect(m_environmentCombo, qOverload<int>(&QComboBox::currentIndexChanged),
            this, &MainWindow::onEnvironmentChanged);
    connect(btnAddEnvironment, &QPushButton::clicked,
            this, &MainWindow::onAddEnvironment);
    connect(btnSaveEnvironment, &QPushButton::clicked,
            this, &MainWindow::onSaveEnvironment);
    connect(btnDeleteEnvironment, &QPushButton::clicked,
            this, &MainWindow::onDeleteEnvironment);

    m_presetCombo = new QComboBox(w);
    for (const auto &preset : CountryPresets::all())
        m_presetCombo->addItem(preset.displayName, preset.code);
    connect(m_presetCombo, qOverload<int>(&QComboBox::currentIndexChanged),
            this, &MainWindow::onFingerprintPresetChanged);

    // chrome.exe 璺緞 + 娴忚鎸夐挳
    auto *chromeRow = new QHBoxLayout;
    m_chromePathEdit = new QLineEdit(w);
    auto *btnChrome = new QPushButton(tr("浏览..."), w);
    connect(btnChrome, &QPushButton::clicked, this, &MainWindow::onBrowseChrome);
    chromeRow->addWidget(m_chromePathEdit, 1);
    chromeRow->addWidget(btnChrome);

    // 鐢ㄦ埛鏁版嵁鐩綍 + 娴忚鎸夐挳
    auto *userDataRow = new QHBoxLayout;
    m_userDataEdit = new QLineEdit(w);
    auto *btnUserData = new QPushButton(tr("浏览..."), w);
    connect(btnUserData, &QPushButton::clicked, this, &MainWindow::onBrowseUserData);
    userDataRow->addWidget(m_userDataEdit, 1);
    userDataRow->addWidget(btnUserData);

    // 娲诲姩鎸囩汗璺緞 + 鍔犺浇鎸夐挳
    auto *fpFileRow = new QHBoxLayout;
    m_fpFileEdit = new QLineEdit(w);
    auto *btnFpFile = new QPushButton(tr("加载指纹"), w);
    auto *btnSearchFingerprint = new QPushButton(tr("指纹检索"), w);
    connect(btnFpFile, &QPushButton::clicked, this, &MainWindow::onLoadJson);
    connect(btnSearchFingerprint, &QPushButton::clicked,
            this, &MainWindow::onSearchFingerprint);
    fpFileRow->addWidget(m_fpFileEdit, 1);
    fpFileRow->addWidget(btnFpFile);
    fpFileRow->addWidget(btnSearchFingerprint);

    m_uaPreset = new QComboBox(w);
    m_uaPreset->addItem(tr("Windows 10 Chrome 119 (默认)"),
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36");
    m_uaPreset->addItem(tr("Windows 10 Chrome 118"),
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36");
    m_uaPreset->addItem(tr("Windows 10 Chrome 120"),
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36");
    m_uaPreset->addItem(tr("Windows 11 Chrome 118"),
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36");
    m_uaPreset->addItem(tr("Windows 11 Chrome 119"),
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36");
    m_uaPreset->addItem(tr("Windows 11 Chrome 120"),
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36");
    m_uaPreset->addItem(tr("macOS Intel Chrome 118"),
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36");
    m_uaPreset->addItem(tr("macOS Intel Chrome 119"),
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36");
    m_uaPreset->addItem(tr("macOS Intel Chrome 120"),
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36");
    m_uaPreset->addItem(tr("macOS ARM Chrome 118"),
        "Mozilla/5.0 (Macintosh; Apple Silicon Mac OS X 14_0_0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36");
    m_uaPreset->addItem(tr("macOS ARM Chrome 119"),
        "Mozilla/5.0 (Macintosh; Apple Silicon Mac OS X 14_0_0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36");
    m_uaPreset->addItem(tr("macOS ARM Chrome 120"),
        "Mozilla/5.0 (Macintosh; Apple Silicon Mac OS X 14_0_0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36");
    m_uaPreset->addItem(tr("Linux Chrome 118"),
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36");
    m_uaPreset->addItem(tr("Linux Chrome 119"),
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36");
    m_uaPreset->addItem(tr("Linux Chrome 120"),
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36");
    m_uaEdit = new QLineEdit(w);
    m_uaEdit->setText(m_launch.userAgent);
    connect(m_uaPreset, qOverload<int>(&QComboBox::currentIndexChanged),
            this, &MainWindow::applyUaPreset);
    connect(m_uaPreset, qOverload<int>(&QComboBox::activated),
            this, &MainWindow::applyUaPreset);
    // UA 鍙樻洿鏃惰嚜鍔ㄨ仈鍔?clientHint 鍙?TLS Profile
    connect(m_uaEdit, &QLineEdit::textChanged, this, [this](const QString &ua) {
        updateClientHintFromUA(ua);
    });

    form->addRow(tr("指纹预设"),        m_presetCombo);
    form->addRow(tr("chrome.exe 路径"), chromeRow);
    form->addRow(tr("用户数据目录"),    userDataRow);
    form->addRow(tr("当前指纹地址"),    fpFileRow);
    form->addRow(tr("浏览器版本"),      m_uaPreset);
    form->addRow(tr("环境/账号"),        environmentRow);
    form->addRow(tr("User-Agent"),      m_uaEdit);
    return w;
}

QWidget *MainWindow::buildProxyTab()
{
    auto *w = new QWidget;
    auto *form = new QFormLayout(w);

    m_upstreamProxyEnable = new QCheckBox(tr("启用上游代理"), w);
    m_upstreamProxyEnable->setChecked(false);
    m_proxyProtocol = new QComboBox(w);
    m_proxyProtocol->addItems({ "socks5", "http" });
    m_proxyHost = new QLineEdit(m_config.tls.upstreamProxy.host, w);
    m_proxyPort = new QSpinBox(w);
    m_proxyPort->setRange(1, 65535);
    m_proxyPort->setValue(m_config.tls.upstreamProxy.port);
    connect(m_proxyProtocol, &QComboBox::currentTextChanged, this, [this](const QString &protocol) {
        if (!m_proxyPort)
            return;
        const int port = m_proxyPort->value();
        if (protocol == "socks5" && port == 10809)
            m_proxyPort->setValue(10808);
        else if (protocol == "http" && port == 10808)
            m_proxyPort->setValue(10809);
    });
    m_proxyUser = new QLineEdit(w);
    m_proxyPass = new QLineEdit(w);
    m_proxyPass->setEchoMode(QLineEdit::Password);
    auto setUpstreamFieldsEnabled = [this](bool enabled) {
        m_proxyProtocol->setEnabled(enabled);
        m_proxyHost->setEnabled(enabled);
        m_proxyPort->setEnabled(enabled);
        m_proxyUser->setEnabled(enabled);
        m_proxyPass->setEnabled(enabled);
    };
    setUpstreamFieldsEnabled(false);
    connect(m_upstreamProxyEnable, &QCheckBox::toggled,
            this, setUpstreamFieldsEnabled);

    m_mitmEnable = new QCheckBox(tr("启用 MITM"), w);
    m_mitmEnable->setChecked(m_config.tls.enableMitm);
    m_mitmPort = new QSpinBox(w);
    m_mitmPort->setRange(1, 65535);
    m_mitmPort->setValue(m_config.tls.mitmListenPort);
    m_utlsProfile = new QLineEdit(m_config.tls.utlsProfile, w);

    m_ipAlignEnable = new QCheckBox(
        tr("启动前按代理出口 IP 自动对齐指纹(时区/经纬度/语言/WebRTC)"), w);
    m_ipAlignEnable->setChecked(false);

    // 鎵嬪姩鎸囧畾鍑哄彛淇℃伅(API 涓嶅彲鐢ㄦ椂浣滀负澶囬€?
    m_manualEnable = new QCheckBox(tr("启用手动出口信息(API 不可用时备用)"), w);
    m_manualEnable->setChecked(false);
    auto *manualGroup = new QGroupBox(w);
    auto *manualLayout = new QFormLayout(manualGroup);
    m_manualIp = new QLineEdit(w);
    m_manualIp->setPlaceholderText(tr("例如 5.34.220.133"));
    m_manualTz = new QLineEdit(w);
    m_manualTz->setPlaceholderText(tr("例如 Asia/Tokyo"));
    manualLayout->addRow(tr("出口 IP"), m_manualIp);
    manualLayout->addRow(tr("时区"),    m_manualTz);
    // 鍕鹃€夋鑱斿姩鐏拌壊缁?鏈嬀閫夋椂鎵嬪姩瀛楁涓嶅彲缂栬緫
    manualGroup->setEnabled(false);
    connect(m_manualEnable, &QCheckBox::toggled, manualGroup, &QGroupBox::setEnabled);

    form->addRow(m_upstreamProxyEnable);
    form->addRow(tr("上游协议"),     m_proxyProtocol);
    form->addRow(tr("主机"),         m_proxyHost);
    form->addRow(tr("端口"),         m_proxyPort);
    form->addRow(tr("用户名"),       m_proxyUser);
    form->addRow(tr("密码"),         m_proxyPass);
    form->addRow(m_mitmEnable);
    form->addRow(tr("MITM 监听端口"), m_mitmPort);
    form->addRow(tr("uTLS Profile"),  m_utlsProfile);
    form->addRow(m_ipAlignEnable);
    form->addRow(m_manualEnable);
    form->addRow(manualGroup);
    return w;
}

QWidget *MainWindow::buildHardwareTab()
{
    auto *w = new QWidget;
    auto *form = new QFormLayout(w);

    m_webglVendor   = new QLineEdit(m_config.webgl.vendor, w);
    m_webglRenderer = new QLineEdit(m_config.webgl.renderer, w);
    m_hwConcurrency = new QDoubleSpinBox(w);
    m_hwConcurrency->setRange(1, 256);
    m_hwConcurrency->setValue(m_config.hardware.concurrency);
    m_hwMemory = new QDoubleSpinBox(w);
    m_hwMemory->setRange(1, 256);
    m_hwMemory->setValue(m_config.hardware.memory);
    m_canvasNoise = new QDoubleSpinBox(w);
    m_canvasNoise->setRange(0, 100);
    m_canvasNoise->setSingleStep(0.1);
    m_canvasNoise->setValue(m_config.canvasNoise);
    m_webrtcEnable = new QCheckBox(tr("启用 WebRTC"), w);
    m_webrtcEnable->setChecked(m_config.webrtc.enable == "yes");

    form->addRow(tr("WebGL Vendor"),   m_webglVendor);
    form->addRow(tr("WebGL Renderer"), m_webglRenderer);
    form->addRow(tr("CPU 并发数"),     m_hwConcurrency);
    form->addRow(tr("内存(GB)"),      m_hwMemory);
    form->addRow(tr("Canvas 噪声"),    m_canvasNoise);
    form->addRow(m_webrtcEnable);
    return w;
}

QWidget *MainWindow::buildGeoLangTab()
{
    auto *w = new QWidget;
    auto *form = new QFormLayout(w);

    m_longitude = new QDoubleSpinBox(w);
    m_longitude->setRange(-180, 180);
    m_longitude->setDecimals(4);
    m_longitude->setValue(m_config.position.longitude);
    m_latitude = new QDoubleSpinBox(w);
    m_latitude->setRange(-90, 90);
    m_latitude->setDecimals(4);
    m_latitude->setValue(m_config.position.latitude);

    m_langsJs   = new QLineEdit(m_config.languages.js, w);
    m_langsHttp = new QLineEdit(m_config.languages.http, w);
    m_cmdLang   = new QLineEdit(m_launch.lang, w);
    m_timeZone  = new QLineEdit(m_launch.timeZone, w);

    form->addRow(tr("经度"),            m_longitude);
    form->addRow(tr("纬度"),            m_latitude);
    form->addRow(tr("语言 (JS)"),       m_langsJs);
    form->addRow(tr("语言 (HTTP)"),     m_langsHttp);
    form->addRow(tr("--lang"),          m_cmdLang);
    form->addRow(tr("--time-zone"),     m_timeZone);
    return w;
}

QWidget *MainWindow::buildDiagnosticsTab()
{
    auto *w = new QWidget;
    auto *root = new QVBoxLayout(w);

    m_proxyDiagnosticsSummary = new QLabel(w);
    m_proxyDiagnosticsSummary->setWordWrap(true);
    root->addWidget(m_proxyDiagnosticsSummary);

    auto *filterRow = new QHBoxLayout;
    m_proxyDiagnosticsHostFilter = new QLineEdit(w);
    m_proxyDiagnosticsHostFilter->setPlaceholderText(tr("host"));
    m_proxyDiagnosticsLevelFilter = new QComboBox(w);
    m_proxyDiagnosticsLevelFilter->addItem(tr("全部等级"), QString());
    m_proxyDiagnosticsLevelFilter->addItem("error", "error");
    m_proxyDiagnosticsLevelFilter->addItem("warn", "warn");
    m_proxyDiagnosticsLevelFilter->addItem("info", "info");
    m_proxyDiagnosticsLevelFilter->addItem("debug", "debug");
    m_proxyDiagnosticsTextFilter = new QLineEdit(w);
    m_proxyDiagnosticsTextFilter->setPlaceholderText(tr("category / event / path / detail / error"));
    m_proxyDiagnosticsFailureOnly = new QCheckBox(tr("只看失败"), w);
    filterRow->addWidget(new QLabel(tr("过滤"), w));
    filterRow->addWidget(m_proxyDiagnosticsHostFilter, 1);
    filterRow->addWidget(m_proxyDiagnosticsLevelFilter);
    filterRow->addWidget(m_proxyDiagnosticsTextFilter, 2);
    filterRow->addWidget(m_proxyDiagnosticsFailureOnly);
    root->addLayout(filterRow);

    auto *buttonRow = new QHBoxLayout;
    auto *btnRefresh = new QPushButton(tr("刷新诊断"), w);
    auto *btnOpenDir = new QPushButton(tr("打开日志目录"), w);
    auto *btnClear = new QPushButton(tr("清空日志"), w);
    buttonRow->addWidget(btnRefresh);
    buttonRow->addWidget(btnOpenDir);
    buttonRow->addWidget(btnClear);
    buttonRow->addStretch();
    root->addLayout(buttonRow);

    m_proxyDiagnosticsBox = new QPlainTextEdit(w);
    m_proxyDiagnosticsBox->setReadOnly(true);
    m_proxyDiagnosticsBox->setMinimumHeight(320);
    root->addWidget(m_proxyDiagnosticsBox, 1);

    connect(btnRefresh, &QPushButton::clicked, this, &MainWindow::onRefreshProxyDiagnostics);
    connect(m_proxyDiagnosticsHostFilter, &QLineEdit::textChanged,
            this, [this](const QString &) { refreshProxyDiagnostics(); });
    connect(m_proxyDiagnosticsLevelFilter, qOverload<int>(&QComboBox::currentIndexChanged),
            this, [this](int) { refreshProxyDiagnostics(); });
    connect(m_proxyDiagnosticsTextFilter, &QLineEdit::textChanged,
            this, [this](const QString &) { refreshProxyDiagnostics(); });
    connect(m_proxyDiagnosticsFailureOnly, &QCheckBox::toggled,
            this, [this](bool) { refreshProxyDiagnostics(); });
    connect(btnOpenDir, &QPushButton::clicked, this, [this]() {
        const QString dirPath = QFileInfo(getProxyDiagnosticsPath()).absolutePath();
        QDir().mkpath(dirPath);
        QDesktopServices::openUrl(QUrl::fromLocalFile(dirPath));
    });
    connect(btnClear, &QPushButton::clicked, this, [this]() {
        const QString path = getProxyDiagnosticsPath();
        if (!QFileInfo::exists(path)) {
            refreshProxyDiagnostics();
            return;
        }

        const auto choice = QMessageBox::question(
            this,
            tr("清空代理诊断日志"),
            tr("清空当前日志文件？\n%1").arg(QDir::toNativeSeparators(path)),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No);
        if (choice != QMessageBox::Yes)
            return;

        QFile file(path);
        if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
            QMessageBox::warning(this, tr("清空失败"),
                tr("无法清空诊断日志:\n%1").arg(file.errorString()));
            return;
        }
        file.close();
        refreshProxyDiagnostics();
    });

    refreshProxyDiagnostics();
    return w;
}

void MainWindow::onRefreshProxyDiagnostics()
{
    refreshProxyDiagnostics();
}

void MainWindow::refreshProxyDiagnostics()
{
    if (!m_proxyDiagnosticsSummary || !m_proxyDiagnosticsBox)
        return;

    const QString path = getProxyDiagnosticsPath();
    const QString hostFilter = m_proxyDiagnosticsHostFilter
        ? m_proxyDiagnosticsHostFilter->text().trimmed()
        : QString();
    const QString levelFilter = m_proxyDiagnosticsLevelFilter
        ? m_proxyDiagnosticsLevelFilter->currentData().toString()
        : QString();
    const QString textFilter = m_proxyDiagnosticsTextFilter
        ? m_proxyDiagnosticsTextFilter->text().trimmed()
        : QString();
    const bool failureOnly = m_proxyDiagnosticsFailureOnly
                             && m_proxyDiagnosticsFailureOnly->isChecked();

    QFile file(path);
    if (!file.exists()) {
        m_proxyDiagnosticsSummary->setText(tr("诊断日志尚未生成。启动代理后会写入: %1")
            .arg(QDir::toNativeSeparators(path)));
        m_proxyDiagnosticsBox->setPlainText(tr("暂无代理诊断事件。"));
        return;
    }

    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        m_proxyDiagnosticsSummary->setText(tr("无法读取诊断日志: %1").arg(file.errorString()));
        m_proxyDiagnosticsBox->clear();
        return;
    }

    const QList<QByteArray> lines = file.readAll().split('\n');
    const QFileInfo logInfo(path);
    int total = 0;
    int visible = 0;
    int h2Success = 0;
    int h2Failure = 0;
    int h2Canceled = 0;
    int h2Retry = 0;
    int h2RetrySuccess = 0;
    int h2RetryFailure = 0;
    int fallbackSuccess = 0;
    int fallbackFailure = 0;
    int fallbackCanceled = 0;
    int upstreamFailure = 0;
    int tlsFailure = 0;
    int certificateFailure = 0;
    int targetFailure = 0;

    QStringList rendered;
    QStringList recentErrorExplanations;
    const int maxVisibleEvents = 200;
    const int maxRecentErrorExplanations = 5;
    auto eventIsFailure = [](const QString &level,
                             const QString &event,
                             const QString &error,
                             const QString &detail) {
        const QString levelLower = level.toLower();
        const QString eventLower = event.toLower();
        const QString detailLower = detail.toLower();
        return !error.trimmed().isEmpty()
               || levelLower == "error"
               || levelLower == "fatal"
               || eventLower.contains("failure")
               || eventLower.contains("failed")
               || eventLower.contains("error")
               || eventLower.contains("canceled")
               || eventLower.contains("bad_gateway")
               || detailLower.contains("bad gateway");
    };
    auto compactDiagnosticText = [](const QString &text) {
        QString value = text.simplified();
        if (value.size() > 160)
            value = value.left(157) + "...";
        return value;
    };
    auto explainDiagnosticEvent = [&](const QString &category,
                                      const QString &event,
                                      const QString &host,
                                      const QString &requestPath,
                                      const QString &detail,
                                      const QString &error) {
        const QString categoryLower = category.toLower();
        const QString eventLower = event.toLower();
        const QString combinedLower = QString("%1 %2").arg(error, detail).toLower();
        const QString where = host.isEmpty()
            ? QString()
            : (requestPath.isEmpty()
                ? tr(" [%1]").arg(host)
                : tr(" [%1%2]").arg(host, requestPath));
        const QString raw = compactDiagnosticText(error.isEmpty() ? detail : error);
        QString advice;

        if (categoryLower == "upstream") {
            advice = tr("上游代理连接失败，优先检查代理地址、端口、认证信息和上游网络连通性。");
        } else if (categoryLower == "tls") {
            advice = tr("TLS 握手失败，可能是浏览器到本地 MITM、上游链路或目标站点 TLS 协商异常。");
        } else if (categoryLower == "certificate") {
            advice = tr("证书生成或加载失败，检查 RootCA、证书目录权限和目标域名证书签发流程。");
        } else if (categoryLower == "http2_replay"
                   && (eventLower == "request_retry_failure"
                       || eventLower == "request_connection_failure")) {
            advice = tr("HTTP/2 replay 重连或重试失败，建议观察同 host 是否频繁 GOAWAY/reset，并关注 fallback 是否升高。");
        } else if (categoryLower == "http2_replay" && eventLower == "connection_failure") {
            advice = tr("HTTP/2 上游连接建立失败，优先检查目标站点 H2 支持、上游代理质量和 TLS/ALPN 协商。");
        } else if (categoryLower == "fallback" && eventLower == "request_failure") {
            advice = tr("HTTP/1.1 fallback 也失败，通常说明上游代理或目标站点连接本身不可用。");
        } else if (categoryLower == "target") {
            advice = tr("目标站点或隧道转发失败，检查目标连接、响应复制和上游链路稳定性。");
        } else if (categoryLower == "proxy" && eventLower == "listen_failure") {
            advice = tr("本地代理监听失败，通常是 MITM 端口被占用或权限不足。");
        } else if (categoryLower == "proxy" && eventLower == "config_load_failure") {
            advice = tr("代理配置读取失败，检查活动指纹 JSON 是否存在且格式正确。");
        } else if (combinedLower.contains("bad gateway")
                   || eventLower.contains("bad_gateway")) {
            advice = tr("请求最终返回 Bad Gateway，优先查看上游代理失败、H2 replay 失败和 fallback 事件。");
        } else {
            advice = tr("请求失败，结合原始事件名和错误文本继续排查。");
        }

        if (!raw.isEmpty())
            advice += tr(" 原始错误: %1").arg(raw);
        return tr("%1.%2%3: %4").arg(category, event, where, advice);
    };

    for (const QByteArray &rawLine : lines) {
        const QByteArray line = rawLine.trimmed();
        if (line.isEmpty())
            continue;

        QJsonParseError parseError;
        const QJsonDocument doc = QJsonDocument::fromJson(line, &parseError);
        if (parseError.error != QJsonParseError::NoError || !doc.isObject())
            continue;

        const QJsonObject obj = doc.object();
        const QString level = obj.value("level").toString();
        const QString category = obj.value("category").toString();
        const QString event = obj.value("event").toString();
        const QString host = obj.value("host").toString();
        const QString requestPath = obj.value("path").toString();
        const QString detail = obj.value("detail").toString();
        const QString error = obj.value("error").toString();

        ++total;
        if (category == "http2_replay" && (event == "request_success" || event == "request_retry_success"))
            ++h2Success;
        if (category == "http2_replay" && (event == "request_failure" || event == "request_connection_failure" || event == "request_retry_failure"))
            ++h2Failure;
        if (category == "http2_replay" && (event == "request_canceled" || event == "request_retry_canceled"))
            ++h2Canceled;
        if (category == "http2_replay" && event == "request_retry")
            ++h2Retry;
        if (category == "http2_replay" && event == "request_retry_success")
            ++h2RetrySuccess;
        if (category == "http2_replay" && event == "request_retry_failure")
            ++h2RetryFailure;
        if (category == "fallback" && event == "request_success")
            ++fallbackSuccess;
        if (category == "fallback" && event == "request_failure")
            ++fallbackFailure;
        if (category == "fallback" && event == "request_canceled")
            ++fallbackCanceled;
        if (category == "upstream" && event.endsWith("_failure"))
            ++upstreamFailure;
        if (category == "tls" && event.endsWith("_failure"))
            ++tlsFailure;
        if (category == "certificate" && event.endsWith("_failure"))
            ++certificateFailure;
        if (category == "target" && event.endsWith("_failure"))
            ++targetFailure;

        const bool isFailure = eventIsFailure(level, event, error, detail);
        if (isFailure) {
            recentErrorExplanations << explainDiagnosticEvent(category, event, host,
                                                              requestPath, detail, error);
            if (recentErrorExplanations.size() > maxRecentErrorExplanations)
                recentErrorExplanations.removeFirst();
        }
        if (!hostFilter.isEmpty()
            && !host.contains(hostFilter, Qt::CaseInsensitive)) {
            continue;
        }
        if (!levelFilter.isEmpty()
            && level.compare(levelFilter, Qt::CaseInsensitive) != 0) {
            continue;
        }
        if (failureOnly && !isFailure)
            continue;
        if (!textFilter.isEmpty()) {
            const QString searchable = QString("%1 %2 %3 %4 %5")
                .arg(category, event, requestPath, detail, error);
            if (!searchable.contains(textFilter, Qt::CaseInsensitive))
                continue;
        }

        ++visible;
        QStringList parts;
        parts << QString("[%1]").arg(obj.value("time").toString());
        parts << QString("%1.%2").arg(category, event);
        if (!level.isEmpty())
            parts << QString("level=%1").arg(level);
        if (!host.isEmpty())
            parts << QString("host=%1").arg(host);
        if (!requestPath.isEmpty())
            parts << QString("path=%1").arg(requestPath);
        if (!detail.isEmpty())
            parts << QString("detail=%1").arg(detail);
        if (!error.isEmpty())
            parts << QString("error=%1").arg(error);

        rendered << parts.join(" | ");
        if (rendered.size() > maxVisibleEvents)
            rendered.removeFirst();
    }

    const double logSizeKb = static_cast<double>(logInfo.size()) / 1024.0;
    const QString logSizeText = logInfo.size() < 1024 * 1024
        ? tr("%1 KB").arg(logSizeKb, 0, 'f', 1)
        : tr("%1 MB").arg(static_cast<double>(logInfo.size()) / 1024.0 / 1024.0, 0, 'f', 2);
    const QString modifiedText = logInfo.lastModified().isValid()
        ? logInfo.lastModified().toString("yyyy-MM-dd HH:mm:ss")
        : tr("未知");
    const int fallbackTotal = fallbackSuccess + fallbackFailure + fallbackCanceled;
    const int successfulReplayOrFallback = h2Success + fallbackSuccess;
    const double fallbackSuccessRatio = successfulReplayOrFallback > 0
        ? (static_cast<double>(fallbackSuccess) * 100.0
           / static_cast<double>(successfulReplayOrFallback))
        : 0.0;
    QString fallbackRatioText = successfulReplayOrFallback > 0
        ? tr("%1%").arg(fallbackSuccessRatio, 0, 'f', 1)
        : tr("暂无成功请求");
    QStringList diagnosticHints;
    if (successfulReplayOrFallback >= 10 && fallbackSuccessRatio >= 60.0) {
        diagnosticHints << tr("提示: fallback 成功占比较高，当前访问较多已降级到 HTTP/1.1。建议检查上游网络质量、目标站点 H2 稳定性和最近 H2 replay 错误。");
    } else if (successfulReplayOrFallback >= 10 && fallbackSuccessRatio >= 30.0) {
        diagnosticHints << tr("注意: fallback 成功占比偏高。如果目标是保持 HTTP/2 指纹形态，建议重点查看同 host 的 H2 retry/failure 事件。");
    } else if (fallbackTotal > 0 && successfulReplayOrFallback < 10) {
        diagnosticHints << tr("提示: 已出现 fallback 事件，但样本较少，继续访问后再判断比例是否异常。");
    }
    if (fallbackFailure > 0) {
        diagnosticHints << tr("提示: 存在 fallback 失败。若 HTTP/2 和 fallback 都失败，优先检查上游代理连通性和目标站点可达性。");
    }
    if (h2RetryFailure > 0) {
        diagnosticHints << tr("提示: 存在 H2 retry 失败，可能与 GOAWAY/reset、长连接复用或上游代理稳定性有关。");
    }

    QString summaryText =
        tr("日志: %1\n大小 %2 | 更新时间 %3 | 总事件 %4 | 当前显示 %5 | "
           "fallback 成功占比 %6 | H2 成功 %7 | H2 失败 %8 | H2 取消 %9 | H2 retry %10 | "
           "retry 成功 %11 | retry 失败 %12 | fallback 成功 %13 | "
           "fallback 失败 %14 | fallback 取消 %15 | 上游失败 %16 | "
           "TLS 失败 %17 | 证书失败 %18 | 目标/隧道失败 %19")
            .arg(QDir::toNativeSeparators(path))
            .arg(logSizeText)
            .arg(modifiedText)
            .arg(total)
            .arg(visible)
            .arg(fallbackRatioText)
            .arg(h2Success)
            .arg(h2Failure)
            .arg(h2Canceled)
            .arg(h2Retry)
            .arg(h2RetrySuccess)
            .arg(h2RetryFailure)
            .arg(fallbackSuccess)
            .arg(fallbackFailure)
            .arg(fallbackCanceled)
            .arg(upstreamFailure)
            .arg(tlsFailure)
            .arg(certificateFailure)
            .arg(targetFailure);
    if (!diagnosticHints.isEmpty())
        summaryText += "\n" + diagnosticHints.join('\n');
    m_proxyDiagnosticsSummary->setText(
        summaryText);

    QStringList diagnosticsBody;
    if (!recentErrorExplanations.isEmpty()) {
        diagnosticsBody << tr("最近错误解释:");
        for (const QString &explanation : recentErrorExplanations)
            diagnosticsBody << QString(" - %1").arg(explanation);
        diagnosticsBody << QString();
        diagnosticsBody << tr("事件列表:");
    }

    if (total == 0) {
        m_proxyDiagnosticsBox->setPlainText(tr("诊断日志存在，但没有可解析事件。"));
    } else if (rendered.isEmpty()) {
        diagnosticsBody << tr("没有符合当前过滤条件的诊断事件。");
        m_proxyDiagnosticsBox->setPlainText(diagnosticsBody.join('\n'));
    } else {
        diagnosticsBody << rendered;
        m_proxyDiagnosticsBox->setPlainText(diagnosticsBody.join('\n'));
    }
}
// __APPEND_MARKER2__

void MainWindow::collectFromUi()
{
    // 鍩烘湰
    m_launcher.setChromePath(m_chromePathEdit->text());
    m_launcher.setUserDataDir(m_userDataEdit->text());
    m_launcher.setFingerprintFile(getActiveConfigPath());
    m_launch.userAgent = m_uaEdit->text();

    // 浠ｇ悊
    const bool upstreamProxyEnabled = m_upstreamProxyEnable
                                      && m_upstreamProxyEnable->isChecked()
                                      && !m_proxyHost->text().trimmed().isEmpty();
    m_config.tls.upstreamProxy.protocol = FingerprintConfig::normalizeUpstreamProxyProtocol(
        m_proxyProtocol->currentText());
    m_config.tls.upstreamProxy.host     = upstreamProxyEnabled
                                          ? m_proxyHost->text().trimmed()
                                          : QString();
    m_config.tls.upstreamProxy.port     = m_proxyPort->value();
    m_config.tls.upstreamProxy.username = upstreamProxyEnabled ? m_proxyUser->text() : QString();
    m_config.tls.upstreamProxy.password = upstreamProxyEnabled ? m_proxyPass->text() : QString();
    m_config.tls.enableMitm     = m_mitmEnable->isChecked();
    m_config.tls.mitmListenPort = m_mitmPort->value();
    m_config.tls.utlsProfile    = m_utlsProfile->text();
    m_launcher.setProxyEndpoint(
        QString("127.0.0.1:%1").arg(m_config.tls.mitmListenPort));
    m_launcher.setUpstreamProxy(m_config.tls.upstreamProxy.protocol,
                                m_config.tls.upstreamProxy.host,
                                m_config.tls.upstreamProxy.port);
    m_launcher.setProxyPacEnabled(m_config.tls.enableMitm && upstreamProxyEnabled);

    // 纭欢
    m_config.webgl.vendor      = m_webglVendor->text();
    m_config.webgl.renderer    = m_webglRenderer->text();
    m_config.hardware.concurrency = m_hwConcurrency->value();
    m_config.hardware.memory      = m_hwMemory->value();
    m_config.canvasNoise          = m_canvasNoise->value();
    m_config.webrtc.enable        = m_webrtcEnable->isChecked() ? "yes" : "no";

    // 鍦扮悊涓庤瑷€
    m_config.position.longitude = m_longitude->value();
    m_config.position.latitude  = m_latitude->value();
    m_config.languages.js   = m_langsJs->text();
    m_config.languages.http = m_langsHttp->text();
    m_launch.lang     = m_cmdLang->text();
    m_launch.timeZone = m_timeZone->text();

    // 鎵嬪姩鍑哄彛淇℃伅瑕嗙洊(浠呭綋鍕鹃€変簡鎵嬪姩鍚敤鏃跺悓姝ュ埌鍚姩鍛戒护)
    if (m_manualEnable && m_manualEnable->isChecked()) {
        if (m_manualIp && !m_manualIp->text().trimmed().isEmpty())
            m_config.webrtc.publicIp = m_manualIp->text().trimmed();
        if (m_manualTz && !m_manualTz->text().trimmed().isEmpty())
            m_launch.timeZone = m_manualTz->text().trimmed();
    }
}

bool MainWindow::validateLaunchInputs(QString *errorMsg) const
{
    auto fail = [errorMsg](const QString &message) {
        if (errorMsg)
            *errorMsg = message;
        return false;
    };

    const QString chromePath = m_chromePathEdit
        ? m_chromePathEdit->text().trimmed()
        : QString();
    if (chromePath.isEmpty())
        return fail(tr("请先填写 chrome.exe 路径。"));

    const QFileInfo chromeFi(chromePath);
    if (!chromeFi.exists() || !chromeFi.isFile()) {
        return fail(tr("Chrome 路径无效，找不到 chrome.exe:\n%1")
            .arg(QDir::toNativeSeparators(chromePath)));
    }

    const QString userDataDir = m_userDataEdit
        ? m_userDataEdit->text().trimmed()
        : QString();
    if (userDataDir.isEmpty())
        return fail(tr("请先填写用户数据目录。"));

    const QFileInfo userDataFi(userDataDir);
    if (userDataFi.exists() && !userDataFi.isDir()) {
        return fail(tr("用户数据目录无效，该路径不是目录:\n%1")
            .arg(QDir::toNativeSeparators(userDataDir)));
    }

    QDir userData(userDataDir);
    if (!userData.exists() && !QDir().mkpath(userDataDir)) {
        return fail(tr("无法创建用户数据目录:\n%1")
            .arg(QDir::toNativeSeparators(userDataDir)));
    }

    QTemporaryFile writeProbe(QDir(userDataDir).filePath(".ruyi-write-test-XXXXXX.tmp"));
    writeProbe.setAutoRemove(true);
    if (!writeProbe.open()) {
        return fail(tr("用户数据目录不可写:\n%1\n\n错误: %2")
            .arg(QDir::toNativeSeparators(userDataDir), writeProbe.errorString()));
    }
    writeProbe.close();

    const bool upstreamChecked = m_upstreamProxyEnable
                                 && m_upstreamProxyEnable->isChecked();
    const QString upstreamHost = m_proxyHost
        ? m_proxyHost->text().trimmed()
        : QString();
    const int upstreamPort = m_proxyPort ? m_proxyPort->value() : 0;

    if (upstreamChecked) {
        const QString protocol = FingerprintConfig::normalizeUpstreamProxyProtocol(
            m_proxyProtocol ? m_proxyProtocol->currentText() : QString());
        if (protocol != "socks5" && protocol != "http") {
            return fail(tr("上游代理协议无效: %1\n仅支持 socks5 和 http。")
                .arg(m_proxyProtocol ? m_proxyProtocol->currentText() : QString()));
        }
        if (upstreamHost.isEmpty())
            return fail(tr("已启用上游代理，但主机为空。"));
        if (upstreamHost.contains(QRegularExpression("\\s")))
            return fail(tr("上游代理主机不能包含空白字符: %1").arg(upstreamHost));
        if (upstreamPort < 1 || upstreamPort > 65535)
            return fail(tr("上游代理端口无效: %1").arg(upstreamPort));
    }

    const bool mitmChecked = m_mitmEnable && m_mitmEnable->isChecked();
    const bool shouldUseMitmProxy = mitmChecked && upstreamChecked && !upstreamHost.isEmpty();
    if (shouldUseMitmProxy) {
        const int mitmPort = m_mitmPort ? m_mitmPort->value() : 0;
        if (mitmPort < 1 || mitmPort > 65535)
            return fail(tr("MITM 监听端口无效: %1").arg(mitmPort));

        if (!m_proxyManager.isManagingMitmPort(mitmPort)) {
            QTcpServer probeServer;
            if (!probeServer.listen(QHostAddress::LocalHost,
                                    static_cast<quint16>(mitmPort))) {
                return fail(tr("MITM 端口已被占用或不可监听: 127.0.0.1:%1\n\n错误: %2\n请换一个端口，或关闭占用该端口的程序。")
                    .arg(mitmPort)
                    .arg(probeServer.errorString()));
            }
            probeServer.close();
        }
    }

    return true;
}

bool MainWindow::confirmLaunchMode()
{
    const bool mitmChecked = m_mitmEnable && m_mitmEnable->isChecked();
    const bool upstreamChecked = m_upstreamProxyEnable
                                 && m_upstreamProxyEnable->isChecked();
    if (!mitmChecked || upstreamChecked)
        return true;

    const auto choice = QMessageBox::question(
        this,
        tr("确认启动方式"),
        tr("已勾选“启用 MITM”，但未勾选“启用上游代理”。\n\n当前启动将跳过本地 MITM 代理，浏览器会直接访问网络。是否继续？"),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    return choice == QMessageBox::Yes;
}

void MainWindow::pushToUi()
{
    if (m_uaEdit) {
        QSignalBlocker blocker(m_uaEdit);
        m_uaEdit->setText(m_launch.userAgent);
    }
    if (m_cmdLang)
        m_cmdLang->setText(m_launch.lang);
    if (m_timeZone)
        m_timeZone->setText(m_launch.timeZone);

    // 浠ｇ悊璁剧疆
    m_config.tls.upstreamProxy.protocol = FingerprintConfig::normalizeUpstreamProxyProtocol(
        m_config.tls.upstreamProxy.protocol);
    m_proxyProtocol->setCurrentText(m_config.tls.upstreamProxy.protocol);
    m_proxyHost->setText(m_config.tls.upstreamProxy.host);
    m_proxyPort->setValue(m_config.tls.upstreamProxy.port);
    m_proxyUser->setText(m_config.tls.upstreamProxy.username);
    m_proxyPass->setText(m_config.tls.upstreamProxy.password);
    m_mitmEnable->setChecked(m_config.tls.enableMitm);
    m_mitmPort->setValue(m_config.tls.mitmListenPort);
    m_utlsProfile->setText(m_config.tls.utlsProfile);

    // 纭欢鎸囩汗
    m_webglVendor->setText(m_config.webgl.vendor);
    m_webglRenderer->setText(m_config.webgl.renderer);
    m_hwConcurrency->setValue(m_config.hardware.concurrency);
    m_hwMemory->setValue(m_config.hardware.memory);
    m_canvasNoise->setValue(m_config.canvasNoise);
    m_webrtcEnable->setChecked(m_config.webrtc.enable == "yes");

    // 鍦扮悊涓庤瑷€
    m_longitude->setValue(m_config.position.longitude);
    m_latitude->setValue(m_config.position.latitude);
    m_langsJs->setText(m_config.languages.js);
    m_langsHttp->setText(m_config.languages.http);

    if (m_skipNextGeoLangBaselineUpdate) {
        m_skipNextGeoLangBaselineUpdate = false;
    } else {
        rememberGeoLangBaseline();
    }
}

void MainWindow::rememberGeoLangBaseline()
{
    if (!m_longitude || !m_latitude || !m_langsJs || !m_langsHttp
        || !m_cmdLang || !m_timeZone) {
        return;
    }

    m_geoLangBaselineValid = true;
    m_geoLangBaselineLongitude = m_longitude->value();
    m_geoLangBaselineLatitude = m_latitude->value();
    m_geoLangBaselineLanguagesJs = m_langsJs->text();
    m_geoLangBaselineLanguagesHttp = m_langsHttp->text();
    m_geoLangBaselineCmdLang = m_cmdLang->text();
    m_geoLangBaselineTimeZone = m_timeZone->text();
}

MainWindow::GeoLangManualOverrides MainWindow::currentGeoLangManualOverrides() const
{
    GeoLangManualOverrides overrides;
    if (!m_geoLangBaselineValid)
        return overrides;

    const auto changedDouble = [](double a, double b) {
        return std::abs(a - b) > 0.00005;
    };

    overrides.longitude = changedDouble(m_config.position.longitude,
                                        m_geoLangBaselineLongitude);
    overrides.latitude = changedDouble(m_config.position.latitude,
                                       m_geoLangBaselineLatitude);
    overrides.languagesJs = m_config.languages.js != m_geoLangBaselineLanguagesJs;
    overrides.languagesHttp = m_config.languages.http != m_geoLangBaselineLanguagesHttp;
    overrides.cmdLang = m_launch.lang != m_geoLangBaselineCmdLang;
    overrides.timeZone = m_launch.timeZone != m_geoLangBaselineTimeZone;
    return overrides;
}

void MainWindow::onFingerprintPresetChanged(int index)
{
    if (index < 0) return;

    const QString code = m_presetCombo->itemData(index).toString();
    if (code.startsWith("dynamic:"))
        return;

    if (code == "local") {
        CountryPresets::applyLaunchOptions(CountryPresets::byCode(code), m_launch);

        if (m_upstreamProxyEnable)
            m_upstreamProxyEnable->setChecked(false);
        if (m_mitmEnable)
            m_mitmEnable->setChecked(false);
        if (m_ipAlignEnable)
            m_ipAlignEnable->setChecked(false);
        if (m_manualEnable)
            m_manualEnable->setChecked(false);

        m_config.tls.enableMitm = false;
        m_config.tls.upstreamProxy.host.clear();
        m_config.tls.upstreamProxy.username.clear();
        m_config.tls.upstreamProxy.password.clear();
        if (m_proxyHost)
            m_proxyHost->clear();
        if (m_proxyUser)
            m_proxyUser->clear();
        if (m_proxyPass)
            m_proxyPass->clear();

        pushToUi();
        m_fpFileEdit->setText(tr("本机指纹（不使用指纹文件）"));
        onPreview();

        if (!m_startingUp) {
            QMessageBox::information(this, tr("本机指纹已启用"),
                tr("将直接启动浏览器，不进行指纹伪装，不启动 MITM，也不指定上游代理。"));
        }
        return;
    }

    const QString presetPath = getFingerprintPresetPath(code);

    // 鍔犺浇棰勮鎸囩汗鏂囦欢
    QString err;
    if (!m_config.loadFromFile(presetPath, &err)) {
        QMessageBox::warning(this, tr("加载失败"),
            tr("无法加载指纹预设:\n%1\n\n错误: %2")
                .arg(m_presetCombo->currentText(), err));
        return;
    }

    m_config.webrtc.enable = "no";
    CountryPresets::applyLaunchOptions(CountryPresets::byCode(code), m_launch);

    pushToUi();

    // 鍥炲～鍛戒护琛屽弬鏁板埌 UI
    m_cmdLang->setText(m_launch.lang);
    m_timeZone->setText(m_launch.timeZone);

    // 绔嬪嵆鍐欏叆娲诲姩鎸囩汗(瑕嗙洊)
    const QString activePath = getActiveConfigPath();
    if (!m_config.saveToFile(activePath, &err)) {
        QMessageBox::warning(this, tr("保存失败"),
            tr("无法写入活动指纹:\n%1").arg(err));
        return;
    }

    m_fpFileEdit->setText(QDir::toNativeSeparators(presetPath));

    if (!m_startingUp) {
        QMessageBox::information(this, tr("指纹预设已应用"),
            tr("已加载 %1 指纹预设并写入活动指纹。").arg(m_presetCombo->currentText()));
    }

    onPreview();
}

void MainWindow::onLoadJson()
{
    const QString path = QFileDialog::getOpenFileName(
        this,
        tr("加载静态指纹"),
        QDir(QCoreApplication::applicationDirPath()).filePath("configs"),
        tr("JSON 文件 (*.json);;所有文件 (*.*)"));

    if (path.isEmpty()) return;  // 鐢ㄦ埛鍙栨秷

    const FingerprintConfig previousConfig = m_config;
    const LaunchOptions previousLaunch = m_launch;
    QString err;
    if (!m_config.loadFromFile(path, &err)) {
        QMessageBox::warning(this, tr("加载失败"), err);
        return;
    }

    m_launch.useFingerprint = true;
    m_launch.useUserAgent = true;
    m_launch.useLang = true;
    m_launch.useTimeZone = true;
    if (m_launch.userAgent.isEmpty()) {
        m_launch.userAgent =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36";
    }

    // 鍔犺浇鎴愬姛,鍥炲～鎵€鏈?UI 鎺т欢骞舵洿鏂板綋鍓嶆寚绾瑰湴鍧€鏄剧ず
    FingerprintQualityMetadata qualityMetadata;
    qualityMetadata.id = QFileInfo(path).baseName();
    qualityMetadata.file = path;
    qualityMetadata.userAgent = m_launch.userAgent;
    const FingerprintQualityResult quality =
        FingerprintQualityChecker::checkFile(path, qualityMetadata, &err);
    if (!quality.isDisplayable()) {
        m_config = previousConfig;
        m_launch = previousLaunch;
        const QString quarantineDir = QDir(QCoreApplication::applicationDirPath())
            .filePath("configs/quarantine");
        QDir().mkpath(quarantineDir);
        const QString quarantinedPath = QDir(quarantineDir).filePath(QFileInfo(path).fileName());
        if (QFileInfo::exists(quarantinedPath))
            QFile::remove(quarantinedPath);
        QFile::copy(path, quarantinedPath);

        QMessageBox::warning(this, tr("指纹质量不合格"),
            tr("该指纹未通过离线质量校验，已隔离但未应用。\n\n质量分: %1\n状态: %2\n隔离位置:\n%3")
                .arg(quality.score)
                .arg(quality.status)
                .arg(QDir::toNativeSeparators(quarantinedPath)));
        return;
    }

    m_config.webrtc.enable = "no";
    m_fpFileEdit->setText(QDir::toNativeSeparators(path));
    showDynamicPresetLabel(tr("自定义 %1").arg(QFileInfo(path).fileName()),
                           QString("dynamic:custom:%1").arg(path));

    // 浠ｇ悊璁剧疆
    m_config.tls.upstreamProxy.protocol = FingerprintConfig::normalizeUpstreamProxyProtocol(
        m_config.tls.upstreamProxy.protocol);
    m_proxyProtocol->setCurrentText(m_config.tls.upstreamProxy.protocol);
    m_proxyHost->setText(m_config.tls.upstreamProxy.host);
    m_proxyPort->setValue(m_config.tls.upstreamProxy.port);
    m_proxyUser->setText(m_config.tls.upstreamProxy.username);
    m_proxyPass->setText(m_config.tls.upstreamProxy.password);
    m_mitmEnable->setChecked(m_config.tls.enableMitm);
    m_mitmPort->setValue(m_config.tls.mitmListenPort);
    m_utlsProfile->setText(m_config.tls.utlsProfile);

    // 纭欢鎸囩汗
    m_webglVendor->setText(m_config.webgl.vendor);
    m_webglRenderer->setText(m_config.webgl.renderer);
    m_hwConcurrency->setValue(m_config.hardware.concurrency);
    m_hwMemory->setValue(m_config.hardware.memory);
    m_canvasNoise->setValue(m_config.canvasNoise);
    m_webrtcEnable->setChecked(m_config.webrtc.enable == "yes");

    // 鍦扮悊涓庤瑷€
    m_longitude->setValue(m_config.position.longitude);
    m_latitude->setValue(m_config.position.latitude);
    m_langsJs->setText(m_config.languages.js);
    m_langsHttp->setText(m_config.languages.http);
    rememberGeoLangBaseline();
    // 娉ㄦ剰:鍛戒护琛屽弬鏁?lang/timeZone)涓嶅湪 JSON 閲?淇濇寔 UI 褰撳墠鍊间笉鍙?
    QMessageBox::information(this, tr("加载成功"),
        tr("静态指纹已加载:\n%1\n\n点击“启动浏览器”时会自动应用到活动指纹。")
            .arg(QFileInfo(path).fileName()));

    onPreview();  // 鍒锋柊鍛戒护棰勮
}

void MainWindow::onSearchFingerprint()
{
    collectFromUi();

    const QString libraryDir = QDir(QCoreApplication::applicationDirPath())
        .filePath("fingerprints/backup_library");
    if (!QFileInfo::exists(QDir(libraryDir).filePath("index.json"))) {
        QMessageBox::warning(this, tr("指纹库不可用"),
            tr("找不到备用指纹库索引:\n%1")
                .arg(QDir::toNativeSeparators(QDir(libraryDir).filePath("index.json"))));
        return;
    }

    QString preferredCountry;
    QString preferredTimeZone;
    QString preferredLanguage;
    const bool proxyEnabled = m_config.tls.enableMitm
                              || !m_config.tls.upstreamProxy.host.isEmpty();
    QApplication::setOverrideCursor(Qt::WaitCursor);
    QString ipErr;
    const IpInfo currentIp = IpInfoResolver::query(
        m_config.tls.upstreamProxy, proxyEnabled, 5000, &ipErr);
    QApplication::restoreOverrideCursor();
    if (currentIp.valid) {
        preferredCountry = currentIp.country.toUpper();
        const QString localePath = QDir(QCoreApplication::applicationDirPath())
            .filePath("fingerprints/locale_profiles.json");
        const QString seed = QString("%1|%2|%3")
            .arg(m_userDataEdit ? m_userDataEdit->text() : QString(),
                 m_fpFileEdit ? m_fpFileEdit->text() : QString(),
                 preferredCountry);
        const LocaleProfile locale =
            LocaleProfileResolver::selectForCountry(preferredCountry, seed, localePath);
        if (locale.valid) {
            preferredTimeZone = locale.timeZone;
            preferredLanguage = locale.lang;
        } else {
            preferredTimeZone = currentIp.timezone;
            QString js;
            QString http;
            IpInfoResolver::languagesForCountry(currentIp.country, &js, &http, &preferredLanguage);
        }
    }

    FingerprintLibraryDialog dialog(libraryDir,
                                    preferredCountry,
                                    preferredTimeZone,
                                    preferredLanguage,
                                    this);
    if (dialog.exec() != QDialog::Accepted)
        return;

    const FingerprintLibraryProfile profile = dialog.selectedProfile();
    m_launch.useFingerprint = true;
    m_launch.useUserAgent = true;
    m_launch.useLang = true;
    m_launch.useTimeZone = true;
    if (profile.qualityStatus != "verified" && profile.qualityScore < 80) {
        QMessageBox::warning(this, tr("指纹质量不合格"),
            tr("该备用库指纹质量分过低，已阻止应用。\n\n质量分: %1\n状态: %2")
                .arg(profile.qualityScore)
                .arg(profile.qualityStatus));
        return;
    }
    QString relativeFile = profile.file;
    relativeFile.replace('\\', '/');
    const QString sourcePath = QDir(libraryDir).filePath(relativeFile);
    const QString activePath = getActiveConfigPath();

    if (!QFileInfo::exists(sourcePath)) {
        QMessageBox::warning(this, tr("应用失败"),
            tr("找不到指纹文件:\n%1").arg(QDir::toNativeSeparators(sourcePath)));
        return;
    }

    QDir().mkpath(QFileInfo(activePath).absolutePath());
    if (QFileInfo::exists(activePath) && !QFile::remove(activePath)) {
        QMessageBox::warning(this, tr("应用失败"),
            tr("无法覆盖活动指纹:\n%1").arg(QDir::toNativeSeparators(activePath)));
        return;
    }
    if (!QFile::copy(sourcePath, activePath)) {
        QMessageBox::warning(this, tr("应用失败"),
            tr("无法复制指纹到活动配置:\n%1").arg(QDir::toNativeSeparators(activePath)));
        return;
    }

    QString err;
    if (!m_config.loadFromFile(activePath, &err)) {
        QMessageBox::warning(this, tr("应用失败"), err);
        return;
    }

    m_config.webrtc.enable = "no";

    if (!profile.userAgent.isEmpty())
        m_launch.userAgent = profile.userAgent;
    if (!profile.cmdLang.isEmpty())
        m_launch.lang = profile.cmdLang;
    if (!profile.timeZone.isEmpty())
        m_launch.timeZone = profile.timeZone;

    m_fpFileEdit->setText(QDir::toNativeSeparators(activePath));
    showDynamicPresetLabel(tr("指纹库 %1").arg(profile.id),
                           QString("dynamic:library:%1").arg(profile.id));
    if (m_ipAlignEnable)
        m_ipAlignEnable->setChecked(true);

    pushToUi();
    onPreview();

    QMessageBox::information(this, tr("指纹已应用"),
        tr("已应用指纹:\n%1\n\n已启用启动前 IP 自动对齐。")
            .arg(profile.id));
}

void MainWindow::onSaveJson()
{
    collectFromUi();

    const QString path = QFileDialog::getSaveFileName(
        this,
        tr("保存静态指纹"),
        QDir(QCoreApplication::applicationDirPath()).filePath("configs/my_fingerprint.json"),
        tr("JSON 文件 (*.json);;所有文件 (*.*)"));

    if (path.isEmpty()) return;  // 鐢ㄦ埛鍙栨秷

    QString err;
    if (m_config.saveToFile(path, &err)) {
        QMessageBox::information(this, tr("保存成功"),
            tr("静态指纹已保存:\n%1").arg(QDir::toNativeSeparators(path)));
    } else {
        QMessageBox::warning(this, tr("保存失败"), err);
    }
}

void MainWindow::onPreview()
{
    collectFromUi();
    m_previewBox->setPlainText(m_launcher.previewCommand(m_launch));
}

void MainWindow::onLaunch()
{
    auto setLaunchStatus = [this](const QString &message) {
        statusBar()->showMessage(message);
        QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
    };

    setLaunchStatus(tr("准备启动..."));
    collectFromUi();

    setLaunchStatus(tr("校验启动配置..."));
    QString err;
    if (!validateLaunchInputs(&err)) {
        setLaunchStatus(tr("配置校验失败"));
        QMessageBox::warning(this, tr("配置校验失败"), err);
        return;
    }
    if (!confirmLaunchMode()) {
        setLaunchStatus(tr("启动已取消"));
        return;
    }

    const GeoLangManualOverrides manualOverrides = currentGeoLangManualOverrides();
    const bool hasManualGeoLangOverrides = manualOverrides.longitude
                                           || manualOverrides.latitude
                                           || manualOverrides.languagesJs
                                           || manualOverrides.languagesHttp
                                           || manualOverrides.cmdLang
                                           || manualOverrides.timeZone;

    // 鍚姩鍓?鑻ュ惎鐢?IP 瀵归綈,鍏堟煡褰撳墠浠ｇ悊鍑哄彛 IP 骞跺榻愭墍鏈?IP 鐩稿叧鎸囩汗
    QString alignSummary;
    bool alignOk = false;
    if (m_ipAlignEnable && m_ipAlignEnable->isChecked()) {
        setLaunchStatus(tr("按出口 IP 对齐指纹..."));
        alignOk = alignFingerprintToCurrentIp(&alignSummary, &err, manualOverrides);
        if (!alignOk) {
            // collectFromUi() 宸叉彁鍓嶅皢鎵嬪姩 IP/鏃跺尯鍚屾鍒?m_config/m_launch
            const bool manualChecked = m_manualEnable && m_manualEnable->isChecked();
            if (manualChecked) {
                alignOk = true;
                alignSummary = tr("(使用手动填写的出口信息)");
                if (hasManualGeoLangOverrides)
                    m_skipNextGeoLangBaselineUpdate = true;
                pushToUi();
                m_cmdLang->setText(m_launch.lang);
                m_timeZone->setText(m_launch.timeZone);
                onPreview();
            } else {
                // API 澶辫触涓旀棤鎵嬪姩澶囬€?鈫?璇㈤棶鐢ㄦ埛
                const auto choice = QMessageBox::question(this, tr("IP 对齐失败"),
                    tr("无法按当前 IP 对齐指纹:\n%1\n\n请勾选并填写“手动指定出口信息”备用，或使用静态指纹直接启动。").arg(err),
                    QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
                if (choice != QMessageBox::Yes) {
                    setLaunchStatus(tr("启动已取消"));
                    return;
                }
            }
        } else {
            if (hasManualGeoLangOverrides)
                m_skipNextGeoLangBaselineUpdate = true;
            pushToUi();
            m_cmdLang->setText(m_launch.lang);
            m_timeZone->setText(m_launch.timeZone);
            onPreview();
        }
    }

    // 鎶?鍙兘宸插榻愮殑)閰嶇疆鍐欏叆娲诲姩鎸囩汗(鍥哄畾璺緞)
    const QString activePath = getActiveConfigPath();
    setLaunchStatus(tr("写入配置..."));
    if (!m_config.saveToFile(activePath, &err)) {
        setLaunchStatus(tr("写入配置失败"));
        QMessageBox::warning(this, tr("启动失败"),
            tr("无法写入活动指纹:\n%1").arg(err));
        return;
    }

    setLaunchStatus(tr("保存环境状态..."));
    saveCurrentEnvironmentSnapshot();
    saveUiState();

    const QByteArray proxyConfigSignature =
        QJsonDocument(m_config.toJson()).toJson(QJsonDocument::Compact);
    m_launcher.setFingerprintFile(activePath);

    // ---- 启动 MITM 代理 ----
    const bool upstreamProxyEnabled = !m_config.tls.upstreamProxy.host.trimmed().isEmpty();
    const bool shouldUseMitmProxy = m_config.tls.enableMitm && upstreamProxyEnabled;
    if (shouldUseMitmProxy) {
        QString proxyErr;
        auto proxyStageText = [this](ProxyManager::StartupStage stage) {
            switch (stage) {
            case ProxyManager::StartupStage::CheckingExisting:
                return tr("检查已有代理...");
            case ProxyManager::StartupStage::ReusingExisting:
                return tr("复用已就绪代理...");
            case ProxyManager::StartupStage::StoppingExisting:
                return tr("停止旧代理...");
            case ProxyManager::StartupStage::StartingProcess:
                return tr("启动代理...");
            case ProxyManager::StartupStage::WaitingForStarted:
                return tr("等待代理进程启动...");
            case ProxyManager::StartupStage::WaitingForMitmPort:
                return tr("等待代理就绪...");
            case ProxyManager::StartupStage::Ready:
                return tr("代理已就绪");
            }
            return tr("启动代理...");
        };
        if (!m_proxyManager.ensureRunning(QCoreApplication::applicationDirPath(),
                                          m_config.tls.mitmListenPort,
                                          proxyConfigSignature,
                                          &proxyErr,
                                          [&](ProxyManager::StartupStage stage) {
                                              setLaunchStatus(proxyStageText(stage));
                                          })) {
            setLaunchStatus(tr("代理启动失败"));
            refreshProxyDiagnostics();
            QMessageBox::warning(this, tr("代理启动失败"), proxyErr);
            return;
        }
        refreshProxyDiagnostics();
    } else {
        setLaunchStatus(tr("跳过代理启动..."));
        m_proxyManager.stop(2000);
        refreshProxyDiagnostics();
    }

    // ---- 鍚姩娴忚鍣?----
    setLaunchStatus(tr("启动浏览器..."));
    qint64 browserPid = 0;
    if (m_launcher.launch(m_launch, &err, &browserPid)) {
        if (browserPid > 0 && !m_browserPids.contains(browserPid))
            m_browserPids.append(browserPid);
        setLaunchStatus(tr("浏览器已启动"));
        QMessageBox::information(this, tr("已启动"),
            tr("浏览器已启动"));
    } else {
        setLaunchStatus(tr("浏览器启动失败"));
        QMessageBox::warning(this, tr("启动失败"), err);
    }
}

bool MainWindow::alignFingerprintToCurrentIp(QString *summary,
                                             QString *errorMsg,
                                             const GeoLangManualOverrides &manualOverrides)
{
    // 閫氳繃褰撳墠涓婃父浠ｇ悊鏌ヨ鐪熷疄鍑哄彛 IP 淇℃伅
    const bool proxyEnabled = m_config.tls.enableMitm
                              || !m_config.tls.upstreamProxy.host.isEmpty();

    // 娉ㄦ剰:杩欐槸鍚屾缃戠粶璇锋眰,鍔犱釜绛夊緟鍏夋爣
    QApplication::setOverrideCursor(Qt::WaitCursor);
    QString qErr;
    const IpInfo info = IpInfoResolver::query(
        m_config.tls.upstreamProxy, proxyEnabled, 10000, &qErr);
    QApplication::restoreOverrideCursor();

    if (!info.valid) {
        if (errorMsg) *errorMsg = qErr;
        return false;
    }

    QStringList changes;
    QString ipLine = tr("出口 IP: %1").arg(info.ip);
    const QString locationText = QString("%1 %2").arg(info.country, info.city).trimmed();
    if (!locationText.isEmpty())
        ipLine += QString(" (%1)").arg(locationText);
    changes << ipLine;

    // 1) WebRTC 鍏綉 IP 瀵归綈涓虹湡瀹炲嚭鍙?IP
    m_config.webrtc.publicIp = info.ip;

    const QString countryCode = info.country.toUpper();
    const QString localePath = QDir(QCoreApplication::applicationDirPath())
        .filePath("fingerprints/locale_profiles.json");
    const QString seed = QString("%1|%2|%3")
        .arg(m_userDataEdit ? m_userDataEdit->text() : QString(),
             m_fpFileEdit ? m_fpFileEdit->text() : QString(),
             countryCode);
    const QString manualTimeZone = m_launch.timeZone.trimmed();
    LocaleProfile locale;
    if (manualOverrides.timeZone) {
        locale = LocaleProfileResolver::selectForCountryAndTimeZone(
            countryCode, manualTimeZone, seed, localePath);
    }
    if (!locale.valid) {
        locale = LocaleProfileResolver::selectForCountry(countryCode, seed, localePath);
    }

    if (locale.valid) {
        const bool manualPosition = manualOverrides.longitude || manualOverrides.latitude;
        const bool manualLanguage = manualOverrides.languagesJs
                                    || manualOverrides.languagesHttp
                                    || manualOverrides.cmdLang;
        const bool manualTimeZoneMatched = manualOverrides.timeZone
                                           && locale.timeZone == manualTimeZone;

        if (!manualPosition && (!manualOverrides.timeZone || manualTimeZoneMatched)) {
            m_config.position.longitude = locale.longitude;
            m_config.position.latitude = locale.latitude;
            m_config.position.accuracy = locale.accuracy;
        }
        if (!manualOverrides.timeZone) {
            m_launch.timeZone = locale.timeZone;
        }
        if (!manualLanguage) {
            m_config.languages.js = locale.languagesJs;
            m_config.languages.http = locale.languagesHttp;
            m_launch.lang = locale.lang;
        }

        changes << tr("地区变体: %1 / %2").arg(locale.city, locale.lang);
        if (manualPosition) {
            changes << tr("经纬度: 保留手动值 %1, %2")
                           .arg(m_config.position.longitude, 0, 'f', 5)
                           .arg(m_config.position.latitude, 0, 'f', 5);
        } else if (manualOverrides.timeZone && !manualTimeZoneMatched) {
            changes << tr("经纬度: 保留当前值(未找到手动时区对应地区)");
        } else {
            changes << tr("经纬度: %1, %2")
                           .arg(locale.longitude, 0, 'f', 5)
                           .arg(locale.latitude, 0, 'f', 5);
        }
        if (manualOverrides.timeZone)
            changes << tr("时区: 保留手动值 %1").arg(m_launch.timeZone);
        else
            changes << tr("时区: %1").arg(locale.timeZone);
        if (manualLanguage)
            changes << tr("语言: 保留手动值 %1").arg(m_launch.lang);
        else
            changes << tr("语言: %1").arg(locale.lang);
    } else {
        const bool manualPosition = manualOverrides.longitude || manualOverrides.latitude;
        const bool manualLanguage = manualOverrides.languagesJs
                                    || manualOverrides.languagesHttp
                                    || manualOverrides.cmdLang;

        if (info.hasLoc && !manualPosition) {
            m_config.position.longitude = info.longitude;
            m_config.position.latitude  = info.latitude;
            changes << tr("经纬度: %1, %2")
                           .arg(info.longitude).arg(info.latitude);
        } else if (manualPosition) {
            changes << tr("经纬度: 保留手动值 %1, %2")
                           .arg(m_config.position.longitude, 0, 'f', 5)
                           .arg(m_config.position.latitude, 0, 'f', 5);
        }

        if (!info.timezone.isEmpty() && !manualOverrides.timeZone) {
            m_launch.timeZone = info.timezone;
            changes << tr("时区: %1").arg(info.timezone);
        } else if (manualOverrides.timeZone) {
            changes << tr("时区: 保留手动值 %1").arg(m_launch.timeZone);
        }

        if (manualLanguage) {
            changes << tr("语言: 保留手动值 %1").arg(m_launch.lang);
        } else {
            QString js, http, lang;
            IpInfoResolver::languagesForCountry(info.country, &js, &http, &lang);
            m_config.languages.js   = js;
            m_config.languages.http = http;
            m_launch.lang           = lang;
            changes << tr("语言: %1").arg(lang);
        }
    }

    if (summary) *summary = changes.join('\n');
    return true;
}

void MainWindow::onBrowseChrome()
{
    const QString path = QFileDialog::getOpenFileName(
        this,
        tr("选择 chrome.exe"),
        "C:/",
        tr("可执行文件 (*.exe);;所有文件 (*.*)"));

    if (!path.isEmpty()) {
        m_chromePathEdit->setText(QDir::toNativeSeparators(path));
    }
}

void MainWindow::onBrowseUserData()
{
    const QString dir = QFileDialog::getExistingDirectory(
        this,
        tr("选择用户数据目录"),
        "C:/",
        QFileDialog::ShowDirsOnly | QFileDialog::DontResolveSymlinks);

    if (!dir.isEmpty()) {
        m_userDataEdit->setText(QDir::toNativeSeparators(dir));
    }
}

static QString uiStatePath()
{
    return QDir(QCoreApplication::applicationDirPath())
        .filePath("configs/ui_state.json");
}

static int environmentIndexById(const QJsonArray &items, const QString &id)
{
    for (int i = 0; i < items.size(); ++i) {
        if (items.at(i).toObject().value("id").toString() == id)
            return i;
    }
    return -1;
}

static QString safeEnvironmentDirName(QString name)
{
    name = name.trimmed().toLower();
    name.replace(QRegularExpression("[^a-z0-9._-]+"), "_");
    name = name.trimmed();
    while (name.startsWith('_'))
        name.remove(0, 1);
    while (name.endsWith('_'))
        name.chop(1);
    if (name.isEmpty())
        name = "env";
    return name.left(48);
}

QJsonObject MainWindow::buildUiStateSnapshot()
{
    collectFromUi();

    QJsonObject root;
    root["fingerprint"] = m_config.toJson();
    if (!m_currentEnvironmentId.isEmpty())
        root["activeEnvironmentId"] = m_currentEnvironmentId;

    QJsonObject launch;
    launch["userAgent"] = m_launch.userAgent;
    launch["lang"]      = m_launch.lang;
    launch["timeZone"]  = m_launch.timeZone;
    launch["useFingerprint"] = m_launch.useFingerprint;
    launch["useUserAgent"] = m_launch.useUserAgent;
    launch["useLang"] = m_launch.useLang;
    launch["useTimeZone"] = m_launch.useTimeZone;
    root["launch"] = launch;

    QJsonObject ui;
    ui["presetIndex"]   = m_presetCombo ? m_presetCombo->currentIndex() : 0;
    ui["chromePath"]    = m_chromePathEdit ? m_chromePathEdit->text() : "";
    ui["userDataDir"]   = m_userDataEdit ? m_userDataEdit->text() : "";
    ui["upstreamProxyEnable"] = m_upstreamProxyEnable && m_upstreamProxyEnable->isChecked();
    ui["proxyProtocol"] = m_proxyProtocol ? m_proxyProtocol->currentText() : "";
    ui["proxyHost"]     = m_proxyHost ? m_proxyHost->text() : "";
    ui["proxyPort"]     = m_proxyPort ? m_proxyPort->value() : 10808;
    ui["proxyUser"]     = m_proxyUser ? m_proxyUser->text() : "";
    ui["proxyPass"]     = m_proxyPass ? m_proxyPass->text() : "";
    ui["ipAlignEnable"] = m_ipAlignEnable && m_ipAlignEnable->isChecked();
    ui["manualEnable"]  = m_manualEnable && m_manualEnable->isChecked();
    ui["manualIp"]      = m_manualIp ? m_manualIp->text() : "";
    ui["manualTz"]      = m_manualTz ? m_manualTz->text() : "";
    ui["showTrayHint"]  = m_showTrayHint;
    root["ui"] = ui;

    return root;
}

void MainWindow::applyUiStateSnapshot(const QJsonObject &root)
{
    const QJsonObject fingerprint = root.value("fingerprint").toObject();
    if (!fingerprint.isEmpty())
        m_config.loadFromJson(fingerprint);

    const QJsonObject launch = root.value("launch").toObject();
    m_launch.userAgent = launch.value("userAgent").toString(m_launch.userAgent);
    m_launch.lang      = launch.value("lang").toString(m_launch.lang);
    m_launch.timeZone  = launch.value("timeZone").toString(m_launch.timeZone);
    m_launch.useFingerprint = launch.value("useFingerprint").toBool(m_launch.useFingerprint);
    m_launch.useUserAgent = launch.value("useUserAgent").toBool(m_launch.useUserAgent);
    m_launch.useLang = launch.value("useLang").toBool(m_launch.useLang);
    m_launch.useTimeZone = launch.value("useTimeZone").toBool(m_launch.useTimeZone);

    const QRegularExpression supportedChromeRe(R"(Chrome/(118|119|120)\.)");
    if (m_launch.useUserAgent
        && !supportedChromeRe.match(m_launch.userAgent).hasMatch()) {
        m_launch.userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                             "AppleWebKit/537.36 (KHTML, like Gecko) "
                             "Chrome/119.0.0.0 Safari/537.36";
    }

    const QJsonObject ui = root.value("ui").toObject();
    if (m_presetCombo) {
        QSignalBlocker blocker(m_presetCombo);
        const int index = ui.value("presetIndex").toInt(0);
        if (index >= 0 && index < m_presetCombo->count())
            m_presetCombo->setCurrentIndex(index);
        const QString code = m_presetCombo->currentData().toString();
        if (!code.isEmpty())
            m_fpFileEdit->setText(
                QDir::toNativeSeparators(getFingerprintPresetPath(code)));
    }
    if (m_chromePathEdit)
        m_chromePathEdit->setText(ui.value("chromePath").toString());
    if (m_userDataEdit)
        m_userDataEdit->setText(ui.value("userDataDir").toString());
    if (m_ipAlignEnable)
        m_ipAlignEnable->setChecked(ui.value("ipAlignEnable").toBool());
    if (m_manualEnable)
        m_manualEnable->setChecked(ui.value("manualEnable").toBool());
    if (m_manualIp)
        m_manualIp->setText(ui.value("manualIp").toString());
    if (m_manualTz)
        m_manualTz->setText(ui.value("manualTz").toString());
    m_showTrayHint = ui.value("showTrayHint").toBool(true);

    pushToUi();

    if (m_proxyProtocol) {
        const QString protocol = ui.value("proxyProtocol").toString();
        if (!protocol.isEmpty()) {
            m_config.tls.upstreamProxy.protocol = FingerprintConfig::normalizeUpstreamProxyProtocol(
                protocol, m_config.tls.upstreamProxy.protocol);
            m_proxyProtocol->setCurrentText(m_config.tls.upstreamProxy.protocol);
        }
    }
    if (m_proxyHost)
        m_proxyHost->setText(ui.value("proxyHost").toString(m_proxyHost->text()));
    if (m_proxyPort)
        m_proxyPort->setValue(ui.value("proxyPort").toInt(m_proxyPort->value()));
    if (m_proxyUser)
        m_proxyUser->setText(ui.value("proxyUser").toString());
    if (m_proxyPass)
        m_proxyPass->setText(ui.value("proxyPass").toString());
    if (m_upstreamProxyEnable)
        m_upstreamProxyEnable->setChecked(ui.value("upstreamProxyEnable").toBool(false));

    rememberGeoLangBaseline();
    onPreview();
}

QJsonObject MainWindow::loadEnvironmentStore() const
{
    QFile file(getEnvironmentsPath());
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text))
        return {};

    QJsonParseError error;
    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll(), &error);
    if (error.error != QJsonParseError::NoError || !doc.isObject())
        return {};
    return doc.object();
}

bool MainWindow::saveEnvironmentStore(const QJsonObject &store) const
{
    QDir().mkpath(QFileInfo(getEnvironmentsPath()).absolutePath());
    QSaveFile file(getEnvironmentsPath());
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text))
        return false;
    file.write(QJsonDocument(store).toJson(QJsonDocument::Indented));
    return file.commit();
}

void MainWindow::populateEnvironmentCombo(const QJsonObject &store)
{
    if (!m_environmentCombo)
        return;

    const QJsonArray environments = store.value("environments").toArray();
    const QString activeId = store.value("active").toString(m_currentEnvironmentId);

    m_loadingEnvironment = true;
    m_environmentCombo->clear();
    int activeIndex = -1;
    for (int i = 0; i < environments.size(); ++i) {
        const QJsonObject item = environments.at(i).toObject();
        const QString id = item.value("id").toString();
        const QString name = item.value("name").toString(id);
        m_environmentCombo->addItem(name, id);
        if (id == activeId)
            activeIndex = i;
    }
    if (activeIndex >= 0)
        m_environmentCombo->setCurrentIndex(activeIndex);
    m_loadingEnvironment = false;
}

void MainWindow::loadEnvironments()
{
    QJsonObject store = loadEnvironmentStore();
    QJsonArray environments = store.value("environments").toArray();

    if (environments.isEmpty()) {
        m_currentEnvironmentId = "env_default";
        QJsonObject item;
        item["id"] = m_currentEnvironmentId;
        item["name"] = tr("默认环境");
        item["createdAt"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
        item["updatedAt"] = item["createdAt"];
        item["state"] = buildUiStateSnapshot();
        environments.append(item);
        store["active"] = m_currentEnvironmentId;
        store["environments"] = environments;
        saveEnvironmentStore(store);
        populateEnvironmentCombo(store);
        return;
    }

    QString activeId = store.value("active").toString();
    if (activeId.isEmpty())
        activeId = environments.first().toObject().value("id").toString();
    m_currentEnvironmentId = activeId;
    store["active"] = activeId;
    populateEnvironmentCombo(store);
    applyEnvironmentSnapshot(activeId, store);
    saveEnvironmentStore(store);
}

bool MainWindow::saveCurrentEnvironmentSnapshot()
{
    if (m_currentEnvironmentId.isEmpty())
        return false;

    QJsonObject store = loadEnvironmentStore();
    QJsonArray environments = store.value("environments").toArray();
    int index = environmentIndexById(environments, m_currentEnvironmentId);
    QJsonObject item;
    if (index >= 0) {
        item = environments.at(index).toObject();
    } else {
        item["id"] = m_currentEnvironmentId;
        item["name"] = tr("默认环境");
        item["createdAt"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
        index = environments.size();
    }

    item["state"] = buildUiStateSnapshot();
    item["updatedAt"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    if (index < environments.size())
        environments.replace(index, item);
    else
        environments.append(item);

    store["active"] = m_currentEnvironmentId;
    store["environments"] = environments;
    return saveEnvironmentStore(store);
}

bool MainWindow::applyEnvironmentSnapshot(const QString &environmentId,
                                          const QJsonObject &store)
{
    const QJsonArray environments = store.value("environments").toArray();
    const int index = environmentIndexById(environments, environmentId);
    if (index < 0)
        return false;

    const QJsonObject item = environments.at(index).toObject();
    const QJsonObject state = item.value("state").toObject();
    if (state.isEmpty())
        return false;

    m_currentEnvironmentId = environmentId;
    applyUiStateSnapshot(state);

    if (m_environmentCombo) {
        QSignalBlocker blocker(m_environmentCombo);
        const int comboIndex = m_environmentCombo->findData(environmentId);
        if (comboIndex >= 0)
            m_environmentCombo->setCurrentIndex(comboIndex);
    }
    return true;
}

QString MainWindow::makeEnvironmentId() const
{
    return QString("env_%1").arg(QDateTime::currentMSecsSinceEpoch());
}

QString MainWindow::defaultEnvironmentUserDataDir(const QString &name,
                                                  const QString &environmentId) const
{
    const QString dirName = QString("%1_%2")
        .arg(safeEnvironmentDirName(name), environmentId.right(6));
    return QDir(QCoreApplication::applicationDirPath())
        .filePath(QString("profiles/%1").arg(dirName));
}

void MainWindow::saveUiState()
{
    collectFromUi();   // 纭繚 m_config / m_launch 涓?UI 鍚屾

    QJsonObject root;
    root["fingerprint"] = m_config.toJson();

    QJsonObject launch;
    launch["userAgent"] = m_launch.userAgent;
    launch["lang"]      = m_launch.lang;
    launch["timeZone"]  = m_launch.timeZone;
    launch["useFingerprint"] = m_launch.useFingerprint;
    launch["useUserAgent"] = m_launch.useUserAgent;
    launch["useLang"] = m_launch.useLang;
    launch["useTimeZone"] = m_launch.useTimeZone;
    root["launch"] = launch;

    QJsonObject ui;
    ui["presetIndex"]   = m_presetCombo ? m_presetCombo->currentIndex() : 0;
    ui["chromePath"]    = m_chromePathEdit ? m_chromePathEdit->text() : "";
    ui["userDataDir"]   = m_userDataEdit ? m_userDataEdit->text() : "";
    ui["upstreamProxyEnable"] = m_upstreamProxyEnable && m_upstreamProxyEnable->isChecked();
    ui["proxyProtocol"] = m_proxyProtocol ? m_proxyProtocol->currentText() : "";
    ui["proxyHost"]     = m_proxyHost ? m_proxyHost->text() : "";
    ui["proxyPort"]     = m_proxyPort ? m_proxyPort->value() : 10808;
    ui["proxyUser"]     = m_proxyUser ? m_proxyUser->text() : "";
    ui["proxyPass"]     = m_proxyPass ? m_proxyPass->text() : "";
    ui["ipAlignEnable"] = m_ipAlignEnable && m_ipAlignEnable->isChecked();
    ui["manualEnable"]  = m_manualEnable && m_manualEnable->isChecked();
    ui["manualIp"]      = m_manualIp ? m_manualIp->text() : "";
    ui["manualTz"]      = m_manualTz ? m_manualTz->text() : "";
    ui["showTrayHint"]  = m_showTrayHint;
    root["ui"] = ui;
    if (!m_currentEnvironmentId.isEmpty())
        root["activeEnvironmentId"] = m_currentEnvironmentId;

    const QJsonDocument doc(root);

    // 纭繚 configs 鐩綍瀛樺湪
    QDir().mkpath(QFileInfo(uiStatePath()).absolutePath());

    QSaveFile file(uiStatePath());
    if (file.open(QIODevice::WriteOnly)) {
        file.write(doc.toJson(QJsonDocument::Indented));
        file.commit();
    }
}

void MainWindow::loadUiState()
{
    QFile file(uiStatePath());
    if (!file.open(QIODevice::ReadOnly))
        return;   // 棣栨鍚姩鏃犵姸鎬佹枃浠?闈欓粯璺宠繃

    QJsonParseError perr;
    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll(), &perr);
    if (doc.isNull())
        return;

    const QJsonObject root = doc.object();
    m_currentEnvironmentId = root.value("activeEnvironmentId").toString(m_currentEnvironmentId);

    const QJsonObject fingerprint = root.value("fingerprint").toObject();
    if (!fingerprint.isEmpty())
        m_config.loadFromJson(fingerprint);

    const QJsonObject launch = root.value("launch").toObject();
    m_launch.userAgent = launch.value("userAgent").toString(m_launch.userAgent);
    m_launch.lang      = launch.value("lang").toString(m_launch.lang);
    m_launch.timeZone  = launch.value("timeZone").toString(m_launch.timeZone);
    m_launch.useFingerprint = launch.value("useFingerprint").toBool(m_launch.useFingerprint);
    m_launch.useUserAgent = launch.value("useUserAgent").toBool(m_launch.useUserAgent);
    m_launch.useLang = launch.value("useLang").toBool(m_launch.useLang);
    m_launch.useTimeZone = launch.value("useTimeZone").toBool(m_launch.useTimeZone);
    const QRegularExpression supportedChromeRe(R"(Chrome/(118|119|120)\.)");
    if (m_launch.useUserAgent
        && !supportedChromeRe.match(m_launch.userAgent).hasMatch()) {
        m_launch.userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                             "AppleWebKit/537.36 (KHTML, like Gecko) "
                             "Chrome/119.0.0.0 Safari/537.36";
    }

    // 鎭㈠ UI 鎺т欢(闃绘 preset 淇″彿閬垮厤閫掑綊鍔犺浇)
    const QJsonObject ui = root.value("ui").toObject();
    if (m_presetCombo) {
        m_presetCombo->blockSignals(true);
        m_presetCombo->setCurrentIndex(ui.value("presetIndex").toInt(0));
        m_presetCombo->blockSignals(false);
        const QString code = m_presetCombo->currentData().toString();
        if (!code.isEmpty())
            m_fpFileEdit->setText(
                QDir::toNativeSeparators(getFingerprintPresetPath(code)));
    }
    if (m_chromePathEdit)
        m_chromePathEdit->setText(ui.value("chromePath").toString());
    if (m_userDataEdit)
        m_userDataEdit->setText(ui.value("userDataDir").toString());
    if (m_ipAlignEnable)
        m_ipAlignEnable->setChecked(ui.value("ipAlignEnable").toBool());
    if (m_manualEnable)
        m_manualEnable->setChecked(ui.value("manualEnable").toBool());
    if (m_manualIp)
        m_manualIp->setText(ui.value("manualIp").toString());
    if (m_manualTz)
        m_manualTz->setText(ui.value("manualTz").toString());
    m_showTrayHint = ui.value("showTrayHint").toBool(true);

    // 鍥炲～鍛戒护琛屽弬鏁板埌 UI 鎺т欢
    pushToUi();

    if (m_proxyProtocol) {
        const QString protocol = ui.value("proxyProtocol").toString();
        if (!protocol.isEmpty()) {
            m_config.tls.upstreamProxy.protocol = FingerprintConfig::normalizeUpstreamProxyProtocol(
                protocol, m_config.tls.upstreamProxy.protocol);
            m_proxyProtocol->setCurrentText(m_config.tls.upstreamProxy.protocol);
        }
    }
    if (m_proxyHost)
        m_proxyHost->setText(ui.value("proxyHost").toString(m_proxyHost->text()));
    if (m_proxyPort)
        m_proxyPort->setValue(ui.value("proxyPort").toInt(m_proxyPort->value()));
    if (m_proxyUser)
        m_proxyUser->setText(ui.value("proxyUser").toString());
    if (m_proxyPass)
        m_proxyPass->setText(ui.value("proxyPass").toString());
    if (m_upstreamProxyEnable)
        m_upstreamProxyEnable->setChecked(ui.value("upstreamProxyEnable").toBool(false));

    onPreview();
}

void MainWindow::onEnvironmentChanged(int index)
{
    if (m_loadingEnvironment || !m_environmentCombo || index < 0)
        return;

    const QString environmentId = m_environmentCombo->itemData(index).toString();
    if (environmentId.isEmpty() || environmentId == m_currentEnvironmentId)
        return;

    saveCurrentEnvironmentSnapshot();

    QJsonObject store = loadEnvironmentStore();
    store["active"] = environmentId;
    m_currentEnvironmentId = environmentId;
    applyEnvironmentSnapshot(environmentId, store);
    saveEnvironmentStore(store);
    saveUiState();
}

void MainWindow::onAddEnvironment()
{
    bool ok = false;
    const QString name = QInputDialog::getText(
        this,
        tr("新建环境/账号"),
        tr("环境名称"),
        QLineEdit::Normal,
        tr("新环境"),
        &ok).trimmed();
    if (!ok || name.isEmpty())
        return;

    saveCurrentEnvironmentSnapshot();

    QJsonObject store = loadEnvironmentStore();
    QJsonArray environments = store.value("environments").toArray();
    const QString environmentId = makeEnvironmentId();
    const QString userDataDir = defaultEnvironmentUserDataDir(name, environmentId);
    QDir().mkpath(userDataDir);

    QJsonObject state = buildUiStateSnapshot();
    QJsonObject ui = state.value("ui").toObject();
    ui["userDataDir"] = QDir::toNativeSeparators(userDataDir);
    state["ui"] = ui;

    QJsonObject item;
    item["id"] = environmentId;
    item["name"] = name;
    item["createdAt"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    item["updatedAt"] = item["createdAt"];
    item["state"] = state;
    environments.append(item);

    store["active"] = environmentId;
    store["environments"] = environments;
    if (!saveEnvironmentStore(store)) {
        QMessageBox::warning(this, tr("保存失败"),
            tr("无法写入环境列表:\n%1").arg(QDir::toNativeSeparators(getEnvironmentsPath())));
        return;
    }

    m_currentEnvironmentId = environmentId;
    populateEnvironmentCombo(store);
    applyEnvironmentSnapshot(environmentId, store);
    saveUiState();
}

void MainWindow::onSaveEnvironment()
{
    if (m_currentEnvironmentId.isEmpty()) {
        onAddEnvironment();
        return;
    }

    if (!saveCurrentEnvironmentSnapshot()) {
        QMessageBox::warning(this, tr("保存失败"),
            tr("无法写入环境列表:\n%1").arg(QDir::toNativeSeparators(getEnvironmentsPath())));
        return;
    }
    saveUiState();
    QMessageBox::information(this, tr("已保存"), tr("当前环境/账号已保存。"));
}

void MainWindow::onDeleteEnvironment()
{
    if (m_currentEnvironmentId.isEmpty())
        return;

    QJsonObject store = loadEnvironmentStore();
    QJsonArray environments = store.value("environments").toArray();
    if (environments.size() <= 1) {
        QMessageBox::information(this, tr("无法删除"), tr("至少需要保留一个环境。"));
        return;
    }

    const int index = environmentIndexById(environments, m_currentEnvironmentId);
    if (index < 0)
        return;

    const QString name = environments.at(index).toObject().value("name").toString(m_currentEnvironmentId);
    const auto choice = QMessageBox::question(
        this,
        tr("删除环境/账号"),
        tr("仅从列表删除“%1”，不会删除磁盘上的用户数据目录。继续吗？").arg(name),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (choice != QMessageBox::Yes)
        return;

    environments.removeAt(index);
    const QString nextId = environments.first().toObject().value("id").toString();
    store["active"] = nextId;
    store["environments"] = environments;
    if (!saveEnvironmentStore(store)) {
        QMessageBox::warning(this, tr("删除失败"),
            tr("无法写入环境列表:\n%1").arg(QDir::toNativeSeparators(getEnvironmentsPath())));
        return;
    }

    m_currentEnvironmentId = nextId;
    populateEnvironmentCombo(store);
    applyEnvironmentSnapshot(nextId, store);
    saveUiState();
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    saveUiState();
    saveCurrentEnvironmentSnapshot();

    if (!m_quitRequested) {
        if (m_showTrayHint) {
            QMessageBox msg(this);
            msg.setWindowTitle(tr("Ruyi 指纹浏览器控制台"));
            msg.setIcon(QMessageBox::Information);
            msg.setText(tr("控制台将隐藏到系统托盘。"));
            msg.setInformativeText(tr("浏览器和代理会继续运行。需要退出全部程序时，请在托盘菜单中选择“退出全部”。"));
            msg.setStandardButtons(QMessageBox::Ok);

            auto *dontShowAgain = new QCheckBox(tr("不再提示"), &msg);
            msg.setCheckBox(dontShowAgain);
            msg.exec();

            if (dontShowAgain->isChecked()) {
                m_showTrayHint = false;
                saveUiState();
            }
        }
        hide();
        event->ignore();
        return;
    }

    QMainWindow::closeEvent(event);
}

void MainWindow::setupTrayIcon()
{
    if (!QSystemTrayIcon::isSystemTrayAvailable())
        return;

    m_trayIcon = new QSystemTrayIcon(QIcon(":/app_icon.ico"), this);

    auto *menu = new QMenu(this);
    auto *showAction = menu->addAction(tr("显示控制台"));
    auto *exitAction = menu->addAction(tr("退出全部"));

    connect(showAction, &QAction::triggered, this, &MainWindow::onTrayShow);
    connect(exitAction, &QAction::triggered, this, &MainWindow::onTrayExitAll);
    connect(m_trayIcon, &QSystemTrayIcon::activated,
            this, &MainWindow::onTrayActivated);

    m_trayIcon->setContextMenu(menu);
    m_trayIcon->setToolTip(tr("Ruyi 指纹浏览器控制台"));
    m_trayIcon->show();
}

void MainWindow::onTrayActivated(QSystemTrayIcon::ActivationReason reason)
{
    if (reason == QSystemTrayIcon::DoubleClick
        || reason == QSystemTrayIcon::Trigger) {
        onTrayShow();
    }
}

void MainWindow::onTrayShow()
{
    show();
    raise();
    activateWindow();
}

void MainWindow::onTrayExitAll()
{
    m_quitRequested = true;
    saveUiState();
    stopManagedProcesses();
    if (m_trayIcon)
        m_trayIcon->hide();
    close();
    QApplication::quit();
}

void MainWindow::stopManagedProcesses()
{
    stopManagedBrowsers();
    stopManagedProxy();
}

void MainWindow::stopManagedBrowsers()
{
#ifdef Q_OS_WIN
    for (qint64 pid : std::as_const(m_browserPids)) {
        if (pid <= 0)
            continue;
        QProcess::execute("taskkill",
                          { "/PID", QString::number(pid), "/T", "/F" });
    }
#endif
    m_browserPids.clear();
}

void MainWindow::stopManagedProxy()
{
    m_proxyManager.stop();
}

void MainWindow::updateClientHintFromUA(const QString &ua)
{
    // 鎻愬彇 Chrome 瀹屾暣鐗堟湰 & 涓荤増鏈彿
    QString fullVer, majorVer;
    {
        QRegularExpression re(R"(Chrome/(\d+\.\d+\.\d+\.\d+))");
        auto m = re.match(ua);
        if (m.hasMatch()) {
            fullVer = m.captured(1);
            majorVer = fullVer.section('.', 0, 0);
            if (majorVer == "118")
                fullVer = "118.0.2592.119";
            else if (majorVer == "119")
                fullVer = "119.0.6045.123";
            m_config.clientHint.uaFullVersion = fullVer;
            // 鍚屾 TLS Profile
            m_config.tls.utlsProfile = QString("Chrome_%1").arg(majorVer);
            m_utlsProfile->setText(m_config.tls.utlsProfile);
        }
    }

    // 璇嗗埆鎿嶄綔绯荤粺骞惰缃?clientHint
    if (ua.contains("Windows NT 10.0")) {
        m_config.clientHint.platform        = "Windows";
        m_config.clientHint.navigatorPlat   = "Win32";
        m_config.clientHint.architecture    = "x64";
        m_config.clientHint.bitness         = "64";
        m_config.clientHint.mobile          = "?0";
        // Windows 11 build 鍙傝€? 10.0.22000+, 绮楃暐鐢?Chrome 鐗堟湰鍖哄垎
        if (!majorVer.isEmpty() && majorVer.toInt() >= 120)
            m_config.clientHint.platformVersion = "15.0.0";
        else
            m_config.clientHint.platformVersion = "10.0.0";

    } else if (ua.contains("Mac OS X") || ua.contains("Macintosh")) {
        m_config.clientHint.platform        = "macOS";
        m_config.clientHint.navigatorPlat   = "MacIntel";
        m_config.clientHint.bitness         = "64";
        m_config.clientHint.mobile          = "?0";

        if (ua.contains("Apple Silicon") || ua.contains("ARM")) {
            m_config.clientHint.architecture = "arm64";
        } else {
            m_config.clientHint.architecture = "x64";
        }

        // 鎻愬彇 macOS 鐗堟湰,濡?10_15_7 鈫?10.15.7
        QRegularExpression macRe(R"(Mac OS X (\d+)[._](\d+)(?:[._](\d+))?)");
        auto macM = macRe.match(ua);
        if (macM.hasMatch()) {
            QString v = macM.captured(1) + "." + macM.captured(2);
            v += macM.captured(3).isEmpty() ? ".0" : "." + macM.captured(3);
            m_config.clientHint.platformVersion = v;
        } else {
            m_config.clientHint.platformVersion = "10.15.0";
        }

    } else if (ua.contains("Android")) {
        m_config.clientHint.platform        = "Android";
        m_config.clientHint.navigatorPlat   = "Linux armv8l";
        m_config.clientHint.architecture    = "arm64";
        m_config.clientHint.bitness         = "64";
        m_config.clientHint.mobile          = "?1";
        m_config.clientHint.platformVersion = "";

    } else if (ua.contains("Linux")) {
        m_config.clientHint.platform        = "Linux";
        m_config.clientHint.navigatorPlat   = "Linux x86_64";
        m_config.clientHint.architecture    = "x64";
        m_config.clientHint.bitness         = "64";
        m_config.clientHint.mobile          = "?0";
        m_config.clientHint.platformVersion = "";
    }
}

void MainWindow::applyUaPreset(int index)
{
    if (index < 0 || !m_uaPreset || !m_uaEdit)
        return;

    const QString ua = m_uaPreset->itemData(index).toString();
    if (!ua.isEmpty())
        m_uaEdit->setText(ua);
}

void MainWindow::showDynamicPresetLabel(const QString &label, const QString &sourceId)
{
    if (!m_presetCombo)
        return;

    QSignalBlocker blocker(m_presetCombo);
    for (int i = m_presetCombo->count() - 1; i >= 0; --i) {
        if (m_presetCombo->itemData(i).toString().startsWith("dynamic:"))
            m_presetCombo->removeItem(i);
    }

    m_presetCombo->addItem(label, sourceId);
    m_presetCombo->setCurrentIndex(m_presetCombo->count() - 1);
}
