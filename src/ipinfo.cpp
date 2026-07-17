#include "ipinfo.h"

#include <QJsonDocument>
#include <QJsonObject>
#include <QEventLoop>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QStringList>
#include <QTimer>
#include <QUrl>
#include <QtGlobal>

namespace {

QNetworkProxy buildNetworkProxy(const UpstreamProxyConfig &proxy,
                                bool proxyEnabled)
{
    if (!proxyEnabled || proxy.host.trimmed().isEmpty())
        return QNetworkProxy(QNetworkProxy::NoProxy);

    const QString protocol = proxy.protocol.toLower();
    QNetworkProxy::ProxyType type = QNetworkProxy::HttpProxy;
    if (protocol == "socks5")
        type = QNetworkProxy::Socks5Proxy;

    QNetworkProxy networkProxy(type, proxy.host.trimmed(), proxy.port);
    if (!proxy.username.isEmpty()) {
        networkProxy.setUser(proxy.username);
        networkProxy.setPassword(proxy.password);
    }
    return networkProxy;
}

bool runNetworkRequest(const QString &url,
                       const UpstreamProxyConfig &proxy,
                       bool proxyEnabled,
                       int timeoutMs,
                       QByteArray *stdoutData,
                       QString *errorMsg)
{
    QNetworkAccessManager manager;
    manager.setProxy(buildNetworkProxy(proxy, proxyEnabled));

    QNetworkRequest request((QUrl(url)));
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute,
                         QNetworkRequest::NoLessSafeRedirectPolicy);
    request.setHeader(QNetworkRequest::UserAgentHeader, "RuyiBrowserUI/1.0");

    QNetworkReply *reply = manager.get(request);

    QEventLoop loop;
    QTimer timer;
    timer.setSingleShot(true);

    bool timedOut = false;
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QObject::connect(&timer, &QTimer::timeout, [&]() {
        timedOut = true;
        reply->abort();
        loop.quit();
    });

    timer.start(qMax(1, timeoutMs));
    loop.exec();

    if (timedOut) {
        reply->deleteLater();
        if (errorMsg) *errorMsg = "Query timed out.";
        return false;
    }

    const QNetworkReply::NetworkError networkError = reply->error();
    const int httpStatus = reply->attribute(
        QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const QByteArray data = reply->readAll();
    const QString errorString = reply->errorString();
    reply->deleteLater();

    if (networkError != QNetworkReply::NoError) {
        if (errorMsg)
            *errorMsg = QString("network error %1: %2")
                            .arg(static_cast<int>(networkError))
                            .arg(errorString);
        return false;
    }

    if (httpStatus >= 400) {
        if (errorMsg) {
            *errorMsg = QString("HTTP status %1: %2")
                            .arg(httpStatus)
                            .arg(QString::fromUtf8(data).trimmed());
        }
        return false;
    }

    if (stdoutData)
        *stdoutData = data;
    return true;
}

IpInfo parseIpifyResponse(const QByteArray &out, QString *errorMsg)
{
    IpInfo info;

    QJsonParseError perr;
    const QJsonDocument doc = QJsonDocument::fromJson(out, &perr);
    if (doc.isNull() || !doc.isObject()) {
        if (errorMsg)
            *errorMsg = QString("ipify response parse failed: %1").arg(perr.errorString());
        return info;
    }

    const QJsonObject o = doc.object();
    info.ip = o.value("ip").toString().trimmed();
    info.valid = !info.ip.isEmpty();
    if (!info.valid && errorMsg)
        *errorMsg = "ipify response has no ip field.";
    return info;
}

IpInfo parseIpinfoResponse(const QByteArray &out, QString *errorMsg)
{
    IpInfo info;

    QJsonParseError perr;
    const QJsonDocument doc = QJsonDocument::fromJson(out, &perr);
    if (doc.isNull() || !doc.isObject()) {
        if (errorMsg)
            *errorMsg = QString("ipinfo response parse failed: %1").arg(perr.errorString());
        return info;
    }

    const QJsonObject o = doc.object();
    info.ip       = o.value("ip").toString();
    info.country  = o.value("country").toString();
    info.city     = o.value("city").toString();
    info.region   = o.value("region").toString();
    info.timezone = o.value("timezone").toString();

    const QString loc = o.value("loc").toString();
    if (loc.contains(',')) {
        const QStringList parts = loc.split(',');
        if (parts.size() == 2) {
            bool okLat = false;
            bool okLon = false;
            const double lat = parts[0].toDouble(&okLat);
            const double lon = parts[1].toDouble(&okLon);
            if (okLat && okLon) {
                info.latitude  = lat;
                info.longitude = lon;
                info.hasLoc = true;
            }
        }
    }

    info.valid = !info.ip.isEmpty();
    if (!info.valid && errorMsg)
        *errorMsg = "ipinfo response has no ip field.";
    return info;
}

} // namespace

IpInfo IpInfoResolver::query(const UpstreamProxyConfig &proxy,
                             bool proxyEnabled,
                             int timeoutMs,
                             QString *errorMsg)
{
    QByteArray out;

    QString primaryErr;
    if (runNetworkRequest("https://ipinfo.io/json",
                          proxy, proxyEnabled, timeoutMs, &out, &primaryErr)) {
        QString parseErr;
        const IpInfo info = parseIpinfoResponse(out, &parseErr);
        if (info.valid)
            return info;
        primaryErr = parseErr;
    }

    QString backupErr;
    if (runNetworkRequest("https://api.ipify.org?format=json",
                          proxy, proxyEnabled, timeoutMs, &out, &backupErr)) {
        QString parseErr;
        const IpInfo info = parseIpifyResponse(out, &parseErr);
        if (info.valid)
            return info;
        backupErr = parseErr;
    }

    if (errorMsg) {
        *errorMsg = QString("Primary query ipinfo failed: %1\nBackup query ipify failed: %2")
                        .arg(primaryErr, backupErr);
    }
    return IpInfo{};
}

void IpInfoResolver::languagesForCountry(const QString &country,
                                         QString *js,
                                         QString *http,
                                         QString *lang)
{
    struct Entry { const char *cc; const char *js; const char *http; const char *lang; };
    static const Entry table[] = {
        { "CN", "zh-CN,en,en-US",       "zh-CN,zh;q=0.9,en;q=0.8",       "zh-CN" },
        { "US", "en-US,en",             "en-US,en;q=0.9",                "en-US" },
        { "JP", "ja-JP,ja,en-US,en",    "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7", "ja-JP" },
        { "GB", "en-GB,en",             "en-GB,en;q=0.9",                "en-GB" },
        { "DE", "de-DE,de,en",          "de-DE,de;q=0.9,en;q=0.8",       "de-DE" },
        { "FR", "fr-FR,fr,en",          "fr-FR,fr;q=0.9,en;q=0.8",       "fr-FR" },
        { "CA", "en-CA,en,fr-CA",       "en-CA,en;q=0.9,fr-CA;q=0.8",    "en-CA" },
        { "KR", "ko-KR,ko,en-US,en",    "ko-KR,ko;q=0.9,en;q=0.8",       "ko-KR" },
        { "HK", "zh-HK,zh,en",          "zh-HK,zh;q=0.9,en;q=0.8",       "zh-HK" },
        { "TW", "zh-TW,zh,en",          "zh-TW,zh;q=0.9,en;q=0.8",       "zh-TW" },
        { "RU", "ru-RU,ru,en",          "ru-RU,ru;q=0.9,en;q=0.8",       "ru-RU" },
        { "SG", "en-SG,en,zh-CN",       "en-SG,en;q=0.9,zh-CN;q=0.8",    "en-SG" },
    };

    const QString cc = country.toUpper();
    for (const auto &e : table) {
        if (cc == e.cc) {
            if (js)   *js   = e.js;
            if (http) *http = e.http;
            if (lang) *lang = e.lang;
            return;
        }
    }

    if (js)   *js   = "en-US,en";
    if (http) *http = "en-US,en;q=0.9";
    if (lang) *lang = "en-US";
}
