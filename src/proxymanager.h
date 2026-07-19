#ifndef PROXYMANAGER_H
#define PROXYMANAGER_H

#include <QByteArray>
#include <QString>

#include <functional>

class QProcess;

class ProxyManager
{
public:
    enum class StartupStage {
        CheckingExisting,
        ReusingExisting,
        StoppingExisting,
        StartingProcess,
        WaitingForStarted,
        WaitingForMitmPort,
        Ready
    };
    using StartupStatusCallback = std::function<void(StartupStage)>;

    ProxyManager();
    ~ProxyManager();

    ProxyManager(const ProxyManager &) = delete;
    ProxyManager &operator=(const ProxyManager &) = delete;

    bool ensureRunning(const QString &appDir,
                       int mitmPort,
                       const QByteArray &configSignature,
                       QString *errorMsg = nullptr,
                       const StartupStatusCallback &statusCallback = {});
    void stop(int timeoutMs = 3000);
    bool isRunning() const;
    bool isManagingMitmPort(int mitmPort) const;

private:
    bool waitForMitmPort(int mitmPort, int timeoutMs, QString *errorMsg);

    QProcess *m_process = nullptr;
    QByteArray m_configSignature;
    int m_mitmPort = 0;
};

#endif // PROXYMANAGER_H
