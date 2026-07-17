#ifndef BROWSERLAUNCHER_H
#define BROWSERLAUNCHER_H

#include <QString>
#include <QStringList>

struct LaunchOptions;   // 来自 countrypreset.h

// 负责:路径解析 -> PAC base64 -> 参数装配 -> startDetached 拉起
class BrowserLauncher
{
public:
    BrowserLauncher();

    // 可被 UI 覆盖的路径/参数(留空则用内部动态默认值)
    void setChromePath(const QString &path)      { m_chromePath = path; }
    void setUserDataDir(const QString &dir)       { m_userDataDir = dir; }
    void setFingerprintFile(const QString &file)  { m_fpFile = file; }
    void setProxyEndpoint(const QString &hostPort){ m_proxyEndpoint = hostPort; } // 如 “127.0.0.1:49152”
    void setUpstreamProxy(const QString &protocol,
                          const QString &host,
                          int port);
    void setProxyPacEnabled(bool enabled)         { m_proxyPacEnabled = enabled; }

    QString chromePath() const       { return m_chromePath; }
    QString userDataDir() const       { return m_userDataDir; }
    QString fingerprintFile() const   { return m_fpFile; }

    // 把 “PROXY mitm; DIRECT” 的 PAC 脚本编码成 data: URL
    QString buildProxyPacUrl(const QString &proxyEndpoint) const;

    // 组装传给 QProcess 的参数列表(每个元素是”原始值,不带外层引号”)
    QStringList buildArguments(const LaunchOptions &opts) const;

    // 仅供 UI 展示的命令预览(此处才补引号,纯展示用,不用于执行)
    QString previewCommand(const LaunchOptions &opts) const;

    // 独立进程启动;失败时 errorMsg 带原因
    bool launch(const LaunchOptions &opts, QString *errorMsg = nullptr, qint64 *pidOut = nullptr) const;

private:
    QString m_chromePath;
    QString m_userDataDir;
    QString m_fpFile;
    QString m_proxyEndpoint = "127.0.0.1:49152";
    bool    m_proxyPacEnabled = true;
};

#endif // BROWSERLAUNCHER_H
