#include "browserlauncher.h"
#include "countrypreset.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QProcess>
#include <QByteArray>

BrowserLauncher::BrowserLauncher()
{
    // 路径动态化:以可执行程序所在目录为基准,避免硬编码迁移即失效。
    const QString appDir = QCoreApplication::applicationDirPath();

    // 默认 chrome.exe 位于 chrome/Chrome-bin/chrome.exe (配合安装包目录结构)
    m_chromePath = QDir(appDir).filePath("chrome/Chrome-bin/chrome.exe");

    // 默认 user-data-dir 放到程序目录下的 user_data/user1,首次启动自动建
    m_userDataDir = QDir(appDir).filePath("user_data/user1");

    // 默认指纹文件:程序目录/configs/userFingerprint.json
    m_fpFile = QDir(appDir).filePath("configs/userFingerprint.json");
}

void BrowserLauncher::setUpstreamProxy(const QString &protocol,
                                       const QString &host,
                                       int port)
{
    Q_UNUSED(protocol);
    Q_UNUSED(host);
    Q_UNUSED(port);
}

QString BrowserLauncher::buildProxyPacUrl(const QString &proxyEndpoint) const
{
    // Chrome 只连接本地 MITM。上游代理只写入 JSON,由 proxy.exe 转发,
    // 确保链路保持:浏览器 -> MITM -> 上游代理 -> 目标服务器。
    const QString pac = QString(
        "function FindProxyForURL(url, host) { return \"PROXY %1; DIRECT\"; }")
        .arg(proxyEndpoint);

    const QByteArray b64 = pac.toUtf8().toBase64();   // 标准 base64(含 +/=)
    return QString("data:application/x-javascript-config;base64,%1")
        .arg(QString::fromLatin1(b64));
}

QStringList BrowserLauncher::buildArguments(const LaunchOptions &opts) const
{
    // 关键点:每个元素都是“裸值”。
    //   - 含空格的(如 user-agent)由 QProcess 在 Windows 下自动加引号;
    //   - base64 串(--proxy-pac-url)不含空格,作为单个元素原样传递;
    //   - 路径里若含空格也无需我们加引号,QProcess 会处理。
    // 千万不要在这里手动包 "...",否则引号会被当字面量传给 chrome。
    QStringList args;

    if (opts.useFingerprint)
        args << QString("--ruyi-file=%1").arg(QDir::toNativeSeparators(m_fpFile));
    args << QString("--user-data-dir=%1").arg(QDir::toNativeSeparators(m_userDataDir));
    args << "--force-webrtc-ip-handling-policy=disable_non_proxied_udp";
    if (m_proxyPacEnabled) {
        args << QString("--proxy-pac-url=%1").arg(buildProxyPacUrl(m_proxyEndpoint));
        args << "--ignore-certificate-errors";
        args << "--ignore-ssl-errors";
        args << "--allow-insecure-localhost";
        args << "--disable-quic";
    }
    if (opts.useUserAgent && !opts.userAgent.isEmpty())
        args << QString("--user-agent=%1").arg(opts.userAgent);
    if (opts.useLang && !opts.lang.isEmpty())
        args << QString("--lang=%1").arg(opts.lang);
    if (opts.useTimeZone && !opts.timeZone.isEmpty())
        args << QString("--time-zone-for-testing=%1").arg(opts.timeZone);

    return args;
}

QString BrowserLauncher::previewCommand(const LaunchOptions &opts) const
{
    // 仅展示:给每个参数补一对引号,方便用户复制到 cmd 验证。
    // 这与 buildArguments 的“裸值”互不影响(执行走 buildArguments)。
    auto q = [](const QString &s) { return QString("\"%1\"").arg(s); };

    QStringList parts;
    parts << q(QDir::toNativeSeparators(m_chromePath));
    for (const QString &a : buildArguments(opts)) {
        const int eq = a.indexOf('=');
        if (eq > 0) {
            // 形如 --key="value"
            parts << QString("%1=%2").arg(a.left(eq), q(a.mid(eq + 1)));
        } else {
            parts << a;
        }
    }
    return parts.join(' ');
}

bool BrowserLauncher::launch(const LaunchOptions &opts, QString *errorMsg, qint64 *pidOut) const
{
    QFileInfo chromeFi(m_chromePath);
    if (!chromeFi.exists()) {
        if (errorMsg)
            *errorMsg = QString("找不到 chrome.exe: %1")
                            .arg(QDir::toNativeSeparators(m_chromePath));
        return false;
    }

    // 确保 user-data-dir 存在
    QDir().mkpath(m_userDataDir);

    // startDetached:浏览器作为独立进程运行,关闭本控制台不影响它。
    qint64 pid = 0;
    const bool ok = QProcess::startDetached(
        m_chromePath,
        buildArguments(opts),
        chromeFi.absolutePath(),   // 工作目录设为 chrome 所在目录
        &pid);

    if (!ok && errorMsg)
        *errorMsg = "QProcess::startDetached 启动失败(检查路径与权限)";
    if (ok && pidOut)
        *pidOut = pid;

    return ok;
}
