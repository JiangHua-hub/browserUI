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
                                 QString *errorMsg)
{
    const QString proxyExe = QDir(appDir).filePath("proxy.exe");
    if (!QFileInfo::exists(proxyExe)) {
        if (errorMsg) {
            *errorMsg = QString("MITM is enabled, but proxy.exe was not found:\n%1")
                            .arg(QDir::toNativeSeparators(proxyExe));
        }
        return false;
    }

    if (mitmPort < 1 || mitmPort > 65535) {
        if (errorMsg)
            *errorMsg = QString("Invalid MITM listen port: %1").arg(mitmPort);
        return false;
    }

    if (isRunning()
        && m_mitmPort == mitmPort
        && !configSignature.isEmpty()
        && m_configSignature == configSignature
        && waitForMitmPort(mitmPort, 500, nullptr)) {
        return true;
    }

    if (isRunning())
        stop(2000);

    m_process->setProgram(proxyExe);
    m_process->setWorkingDirectory(appDir);
    m_process->start();

    if (!m_process->waitForStarted(5000)) {
        if (errorMsg)
            *errorMsg = QString("Failed to start proxy.exe:\n%1").arg(m_process->errorString());
        return false;
    }

    if (!waitForMitmPort(mitmPort, 5000, errorMsg)) {
        stop(2000);
        return false;
    }

    m_mitmPort = mitmPort;
    m_configSignature = configSignature;
    return true;
}

bool ProxyManager::waitForMitmPort(int mitmPort, int timeoutMs, QString *errorMsg)
{
    QElapsedTimer timer;
    timer.start();

    while (timer.elapsed() < timeoutMs) {
        if (m_process->state() == QProcess::NotRunning) {
            if (errorMsg) {
                *errorMsg = "proxy.exe exited before the MITM port became ready. Check port conflicts, certificates, and upstream proxy settings.";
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
        *errorMsg = QString("proxy.exe started, but 127.0.0.1:%1 did not begin listening within %2 ms.")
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
