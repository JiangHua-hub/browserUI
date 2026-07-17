#ifndef PROXYMANAGER_H
#define PROXYMANAGER_H

#include <QByteArray>
#include <QString>

class QProcess;

class ProxyManager
{
public:
    ProxyManager();
    ~ProxyManager();

    ProxyManager(const ProxyManager &) = delete;
    ProxyManager &operator=(const ProxyManager &) = delete;

    bool ensureRunning(const QString &appDir,
                       int mitmPort,
                       const QByteArray &configSignature,
                       QString *errorMsg = nullptr);
    void stop(int timeoutMs = 3000);
    bool isRunning() const;

private:
    bool waitForMitmPort(int mitmPort, int timeoutMs, QString *errorMsg);

    QProcess *m_process = nullptr;
    QByteArray m_configSignature;
    int m_mitmPort = 0;
};

#endif // PROXYMANAGER_H
