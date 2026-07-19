#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QList>
#include <QSystemTrayIcon>

#include "fingerprintconfig.h"
#include "countrypreset.h"
#include "browserlauncher.h"
#include "proxymanager.h"

class QLineEdit;
class QDoubleSpinBox;
class QSpinBox;
class QComboBox;
class QCheckBox;
class QPlainTextEdit;
class QTabWidget;
class QLabel;

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);

private slots:
    void onFingerprintPresetChanged(int index);  // 指纹预设切换
    void onLoadJson();                           // 加载静态指纹
    void onSearchFingerprint();                  // 从备用指纹库检索并应用
    void onSaveJson();                           // 保存静态指纹
    void onPreview();                            // 刷新命令预览
    void onLaunch();                             // 拉起浏览器

    void onEnvironmentChanged(int index);
    void onAddEnvironment();
    void onSaveEnvironment();
    void onDeleteEnvironment();
    void onBrowseChrome();                       // 浏览选择 chrome.exe
    void onBrowseUserData();                     // 浏览选择用户数据目录
    void onRefreshProxyDiagnostics();
    void onTrayActivated(QSystemTrayIcon::ActivationReason reason);
    void onTrayShow();
    void onTrayExitAll();

private:
    struct GeoLangManualOverrides {
        bool longitude = false;
        bool latitude = false;
        bool languagesJs = false;
        bool languagesHttp = false;
        bool cmdLang = false;
        bool timeZone = false;
    };

    // 各分页构建
    QWidget *buildBasicTab();
    QWidget *buildProxyTab();
    QWidget *buildHardwareTab();
    QWidget *buildGeoLangTab();
    QWidget *buildDiagnosticsTab();

    void collectFromUi();   // UI 控件 -> m_config / m_launch
    bool validateLaunchInputs(QString *errorMsg) const;
    bool confirmLaunchMode();
    void pushToUi();
    void rememberGeoLangBaseline();
    GeoLangManualOverrides currentGeoLangManualOverrides() const;        // m_config / m_launch -> UI 控件(用于联动后回填)

    // 获取活动指纹路径(固定:程序目录/configs/userFingerprint.json)
    QString getActiveConfigPath() const;
    QString getProxyDiagnosticsPath() const;
    QString getEnvironmentsPath() const;
    void refreshProxyDiagnostics();
    QJsonObject buildUiStateSnapshot();
    void applyUiStateSnapshot(const QJsonObject &root);
    QJsonObject loadEnvironmentStore() const;
    bool saveEnvironmentStore(const QJsonObject &store) const;
    void loadEnvironments();
    void populateEnvironmentCombo(const QJsonObject &store);
    bool saveCurrentEnvironmentSnapshot();
    bool applyEnvironmentSnapshot(const QString &environmentId,
                                  const QJsonObject &store);
    QString makeEnvironmentId() const;
    QString defaultEnvironmentUserDataDir(const QString &name,
                                          const QString &environmentId) const;

    // 获取指纹预设文件路径(fingerprints/code.json)
    QString getFingerprintPresetPath(const QString &code) const;

    // 启动前按当前代理出口 IP 对齐所有 IP 相关指纹(时区/经纬度/语言/WebRTC公网IP)。
    // 成功返回 true;失败时 errorMsg 带原因。summary 返回对齐结果说明。
    bool alignFingerprintToCurrentIp(QString *summary,
                                     QString *errorMsg,
                                     const GeoLangManualOverrides &manualOverrides);

    // 关闭时保存 UI 状态,启动时恢复
    void saveUiState();
    void loadUiState();
    void closeEvent(QCloseEvent *event) override;
    void setupTrayIcon();
    void stopManagedProcesses();
    void stopManagedBrowsers();
    void stopManagedProxy();

    // 从 UA 字符串解析并更新 clientHint 及 TLS Profile
    void updateClientHintFromUA(const QString &ua);
    void applyUaPreset(int index);
    void showDynamicPresetLabel(const QString &label, const QString &sourceId);

    // 数据模型
    FingerprintConfig m_config;
    LaunchOptions     m_launch;
    BrowserLauncher   m_launcher;
    ProxyManager      m_proxyManager;

    QTabWidget *m_tabs = nullptr;

    // --- 基本设置 ---
    QComboBox      *m_presetCombo    = nullptr;
    QComboBox      *m_environmentCombo = nullptr;
    QLineEdit      *m_chromePathEdit = nullptr;
    QLineEdit      *m_userDataEdit   = nullptr;
    QLineEdit      *m_fpFileEdit     = nullptr;
    QLineEdit      *m_uaEdit         = nullptr;
    QComboBox      *m_uaPreset       = nullptr;

    // --- 代理设置 ---
    QCheckBox *m_upstreamProxyEnable = nullptr;
    QComboBox *m_proxyProtocol = nullptr;
    QLineEdit *m_proxyHost     = nullptr;
    QSpinBox  *m_proxyPort     = nullptr;
    QLineEdit *m_proxyUser     = nullptr;
    QLineEdit *m_proxyPass     = nullptr;
    QCheckBox *m_mitmEnable    = nullptr;
    QSpinBox  *m_mitmPort      = nullptr;
    QLineEdit *m_utlsProfile   = nullptr;
    QCheckBox *m_ipAlignEnable = nullptr;
    QCheckBox *m_manualEnable  = nullptr;   // 启用手动出口信息
    QLineEdit *m_manualIp      = nullptr;   // 手动指定出口 IP(API 不可用时)
    QLineEdit *m_manualTz      = nullptr;   // 手动指定时区(API 不可用时)

    // --- 硬件指纹 ---
    QLineEdit      *m_webglVendor   = nullptr;
    QLineEdit      *m_webglRenderer = nullptr;
    QDoubleSpinBox *m_hwConcurrency = nullptr;
    QDoubleSpinBox *m_hwMemory      = nullptr;
    QDoubleSpinBox *m_canvasNoise   = nullptr;
    QCheckBox      *m_webrtcEnable  = nullptr;

    // --- 地理与语言 ---
    QDoubleSpinBox *m_longitude = nullptr;
    QDoubleSpinBox *m_latitude  = nullptr;
    QLineEdit      *m_langsJs    = nullptr;
    QLineEdit      *m_langsHttp  = nullptr;
    QLineEdit      *m_cmdLang    = nullptr;
    QLineEdit      *m_timeZone   = nullptr;

    // --- 命令预览 ---
    QPlainTextEdit *m_previewBox = nullptr;

    // --- 代理诊断 ---
    QLabel *m_proxyDiagnosticsSummary = nullptr;
    QLineEdit *m_proxyDiagnosticsHostFilter = nullptr;
    QComboBox *m_proxyDiagnosticsLevelFilter = nullptr;
    QLineEdit *m_proxyDiagnosticsTextFilter = nullptr;
    QCheckBox *m_proxyDiagnosticsFailureOnly = nullptr;
    QPlainTextEdit *m_proxyDiagnosticsBox = nullptr;

    // 启动中标记:首次加载预设时不弹信息框
    bool m_startingUp = true;
    bool m_quitRequested = false;
    bool m_showTrayHint = true;
    bool m_skipNextGeoLangBaselineUpdate = false;
    bool m_geoLangBaselineValid = false;
    bool m_loadingEnvironment = false;
    QString m_currentEnvironmentId;
    double m_geoLangBaselineLongitude = 0.0;
    double m_geoLangBaselineLatitude = 0.0;
    QString m_geoLangBaselineLanguagesJs;
    QString m_geoLangBaselineLanguagesHttp;
    QString m_geoLangBaselineCmdLang;
    QString m_geoLangBaselineTimeZone;

    QList<qint64> m_browserPids;
    QSystemTrayIcon *m_trayIcon = nullptr;
};

#endif // MAINWINDOW_H
