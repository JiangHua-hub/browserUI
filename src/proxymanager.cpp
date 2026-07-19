#include "proxymanager.h"

#include <QDir>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QHostAddress>
#include <QProcess>
#include <QTcpSocket>

ProxyManager::ProxyManager()
    : m_process(new QProcess)
{
    m_process->setProcessChannelMode(QProcess::ForwardedChannels);
}

ProxyManager::~ProxyManager()
{
    stop();
    delete m_process;
}

bool ProxyManager::ensureRunning(const QString &appDir,
                                 int mitmPort,
                                 const QByteArray &configSignature,
                                 QString *errorMsg,
                                 const StartupStatusCallback &statusCallback)
{
    auto notify = [&statusCallback](StartupStage stage) {
        if (statusCallback)
            statusCallback(stage);
    };

    const QString proxyExe = QDir(appDir).filePath("proxy.exe");
    if (!QFileInfo::exists(proxyExe)) {
        if (errorMsg) {
            *errorMsg = QString("已启用 MITM，但未找到 proxy.exe:\n%1")
                            .arg(QDir::toNativeSeparators(proxyExe));
        }
        return false;
    }

    if (mitmPort < 1 || mitmPort > 65535) {
        if (errorMsg)
            *errorMsg = QString("MITM 监听端口无效: %1").arg(mitmPort);
        return false;
    }

    notify(StartupStage::CheckingExisting);
    if (isRunning()
        && m_mitmPort == mitmPort
        && !configSignature.isEmpty()
        && m_configSignature == configSignature
        && waitForMitmPort(mitmPort, 500, nullptr)) {
        notify(StartupStage::ReusingExisting);
        notify(StartupStage::Ready);
        return true;
    }

    if (isRunning()) {
        notify(StartupStage::StoppingExisting);
        stop(2000);
    }

    notify(StartupStage::StartingProcess);
    m_process->setProgram(proxyExe);
    m_process->setWorkingDirectory(appDir);
    m_process->start();

    notify(StartupStage::WaitingForStarted);
    if (!m_process->waitForStarted(5000)) {
        if (errorMsg)
            *errorMsg = QString("无法启动 proxy.exe:\n%1").arg(m_process->errorString());
        return false;
    }

    notify(StartupStage::WaitingForMitmPort);
    if (!waitForMitmPort(mitmPort, 5000, errorMsg)) {
        stop(2000);
        return false;
    }

    m_mitmPort = mitmPort;
    m_configSignature = configSignature;
    notify(StartupStage::Ready);
    return true;
}

bool ProxyManager::waitForMitmPort(int mitmPort, int timeoutMs, QString *errorMsg)
{
    QElapsedTimer timer;
    timer.start();

    while (timer.elapsed() < timeoutMs) {
        if (m_process->state() == QProcess::NotRunning) {
            if (errorMsg) {
                *errorMsg = "proxy.exe 在 MITM 端口就绪前已退出。请检查端口占用、证书和上游代理配置。";
            }
            return false;
        }

        QTcpSocket socket;
        socket.connectToHost(QHostAddress::LocalHost, static_cast<quint16>(mitmPort));

        const int elapsedMs = static_cast<int>(timer.elapsed());
        const int remainingMs = timeoutMs - elapsedMs;
        const int probeTimeoutMs = remainingMs < 250 ? remainingMs : 250;
        if (socket.waitForConnected(probeTimeoutMs > 0 ? probeTimeoutMs : 1)) {
            socket.disconnectFromHost();
            return true;
        }

        m_process->waitForFinished(50);
    }

    if (errorMsg) {
        *errorMsg = QString("proxy.exe 已启动，但 127.0.0.1:%1 在 %2 ms 内没有开始监听。")
                        .arg(mitmPort)
                        .arg(timeoutMs);
    }
    return false;
}

void ProxyManager::stop(int timeoutMs)
{
    if (!m_process || m_process->state() == QProcess::NotRunning) {
        m_mitmPort = 0;
        m_configSignature.clear();
        return;
    }

    m_process->terminate();
    if (!m_process->waitForFinished(timeoutMs))
        m_process->kill();
    m_process->waitForFinished(1000);
    m_mitmPort = 0;
    m_configSignature.clear();
}

bool ProxyManager::isRunning() const
{
    return m_process && m_process->state() != QProcess::NotRunning;
}

bool ProxyManager::isManagingMitmPort(int mitmPort) const
{
    return isRunning() && m_mitmPort == mitmPort;
}
