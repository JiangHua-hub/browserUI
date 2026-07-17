#include "fingerprintconfig.h"

#include <QFile>
#include <QSaveFile>
#include <QDir>
#include <QFileInfo>

namespace {
QString normalizedUpstreamProxyProtocolToken(const QString &protocol)
{
    const QString value = protocol.trimmed().toLower();
    if (value == "socks" || value == "socks5")
        return "socks5";
    if (value == "http" || value == "http1" || value == "http/1.1" || value == "http1.1")
        return "http";

    // Legacy UI builds exposed "https" for HTTPS website traffic through an HTTP CONNECT proxy.
    if (value == "https")
        return "http";

    return QString();
}
}

QString FingerprintConfig::normalizeUpstreamProxyProtocol(const QString &protocol,
                                                          const QString &fallback)
{
    const QString normalized = normalizedUpstreamProxyProtocolToken(protocol);
    if (!normalized.isEmpty())
        return normalized;

    const QString normalizedFallback = normalizedUpstreamProxyProtocolToken(fallback);
    return normalizedFallback.isEmpty() ? QStringLiteral("socks5") : normalizedFallback;
}
QJsonObject FingerprintConfig::toJson() const
{
    QJsonObject root;

    root["post"] = post;

    {
        QJsonObject o;
        o["enable"] = portScanEnable;
        root["portScan"] = o;
    }

    root["canvas"] = QJsonObject{ {"noise", canvasNoise} };

    root["webrtc"] = QJsonObject{
        {"enable",  webrtc.enable},
        {"public",  webrtc.publicIp},
        {"private", webrtc.privateIp}
    };

    root["position"] = QJsonObject{
        {"longitude", position.longitude},
        {"latitude",  position.latitude},
        {"altitude",  position.altitude},
        {"accuracy",  position.accuracy}
    };

    root["webgl"] = QJsonObject{
        {"vendor",   webgl.vendor},
        {"renderer", webgl.renderer}
    };

    root["gpu"] = QJsonObject{
        {"device",      gpu.device},
        {"description", gpu.description}
    };

    root["webaudio"] = webaudio;

    root["clientrect"] = QJsonObject{ {"x", clientrectX}, {"y", clientrectY} };

    root["screen"] = QJsonObject{
        {"width",       screen.width},
        {"height",      screen.height},
        {"colorDepth",  screen.colorDepth},
        {"availWidth",  screen.availWidth},
        {"availHeight", screen.availHeight}
    };

    root["mobile"] = QJsonObject{ {"touchsupport", touchsupport} };

    root["hardware"] = QJsonObject{
        {"concurrency", hardware.concurrency},
        {"memory",      hardware.memory}
    };

    // 注意键名含点号 "navigator.platform",QJsonObject 支持任意字符串键
    root["clientHint"] = QJsonObject{
        {"platform",            clientHint.platform},
        {"navigator.platform",  clientHint.navigatorPlat},
        {"platform_version",    clientHint.platformVersion},
        {"ua_full_version",     clientHint.uaFullVersion},
        {"mobile",              clientHint.mobile},
        {"architecture",        clientHint.architecture},
        {"bitness",             clientHint.bitness}
    };

    root["languages"] = QJsonObject{
        {"js",   languages.js},
        {"http", languages.http}
    };

    root["software"] = QJsonObject{
        {"cookie", software.cookie},
        {"java",   software.java},
        {"dnt",    software.dnt}
    };

    root["font"] = QJsonObject{ {"removefont", removeFont} };

    // tls 含二级嵌套 upstream_proxy
    {
        QJsonObject up;
        up["protocol"] = normalizeUpstreamProxyProtocol(tls.upstreamProxy.protocol);
        up["host"]     = tls.upstreamProxy.host;
        up["port"]     = tls.upstreamProxy.port;
        up["username"] = tls.upstreamProxy.username;
        up["password"] = tls.upstreamProxy.password;

        QJsonObject t;
        t["enable_mitm"]      = tls.enableMitm;
        t["mitm_listen_port"] = tls.mitmListenPort;
        t["utls_profile"]     = tls.utlsProfile;
        t["upstream_proxy"]   = up;
        t["http2_fingerprint"] = tls.http2Fingerprint;

        root["tls"] = t;
    }

    return root;
}

bool FingerprintConfig::loadFromFile(const QString &filePath, QString *errorMsg)
{
    QFile file(filePath);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        if (errorMsg) *errorMsg = QString("无法打开文件: %1").arg(file.errorString());
        return false;
    }

    QJsonParseError parseErr;
    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll(), &parseErr);
    if (doc.isNull()) {
        if (errorMsg) *errorMsg = QString("JSON 解析失败: %1").arg(parseErr.errorString());
        return false;
    }

    return loadFromJson(doc.object(), errorMsg);
}

bool FingerprintConfig::loadFromJson(const QJsonObject &root, QString *errorMsg)
{
    (void)errorMsg;

    // 反序列化:从 JSON 读取到结构体(用 value() 带默认值避免缺失键崩溃)
    post = root.value("post").toString(post);
    portScanEnable = root.value("portScan").toObject().value("enable").toString(portScanEnable);
    canvasNoise = root.value("canvas").toObject().value("noise").toDouble(canvasNoise);

    {
        auto o = root.value("webrtc").toObject();
        webrtc.enable = o.value("enable").toString(webrtc.enable);
        webrtc.publicIp = o.value("public").toString(webrtc.publicIp);
        webrtc.privateIp = o.value("private").toString(webrtc.privateIp);
    }

    {
        auto o = root.value("position").toObject();
        position.longitude = o.value("longitude").toDouble(position.longitude);
        position.latitude = o.value("latitude").toDouble(position.latitude);
        position.altitude = o.value("altitude").toDouble(position.altitude);
        position.accuracy = o.value("accuracy").toDouble(position.accuracy);
    }

    {
        auto o = root.value("webgl").toObject();
        webgl.vendor = o.value("vendor").toString(webgl.vendor);
        webgl.renderer = o.value("renderer").toString(webgl.renderer);
    }

    {
        auto o = root.value("gpu").toObject();
        gpu.device = o.value("device").toString(gpu.device);
        gpu.description = o.value("description").toString(gpu.description);
    }

    webaudio = root.value("webaudio").toDouble(webaudio);

    {
        auto o = root.value("clientrect").toObject();
        clientrectX = o.value("x").toDouble(clientrectX);
        clientrectY = o.value("y").toDouble(clientrectY);
    }

    {
        auto o = root.value("screen").toObject();
        screen.width = o.value("width").toDouble(screen.width);
        screen.height = o.value("height").toDouble(screen.height);
        screen.colorDepth = o.value("colorDepth").toDouble(screen.colorDepth);
        screen.availWidth = o.value("availWidth").toDouble(screen.availWidth);
        screen.availHeight = o.value("availHeight").toDouble(screen.availHeight);
    }

    touchsupport = root.value("mobile").toObject().value("touchsupport").toDouble(touchsupport);

    {
        auto o = root.value("hardware").toObject();
        hardware.concurrency = o.value("concurrency").toDouble(hardware.concurrency);
        hardware.memory = o.value("memory").toDouble(hardware.memory);
    }

    {
        auto o = root.value("clientHint").toObject();
        clientHint.platform = o.value("platform").toString(clientHint.platform);
        clientHint.navigatorPlat = o.value("navigator.platform").toString(clientHint.navigatorPlat);
        clientHint.platformVersion = o.value("platform_version").toString(clientHint.platformVersion);
        clientHint.uaFullVersion = o.value("ua_full_version").toString(clientHint.uaFullVersion);
        clientHint.mobile = o.value("mobile").toString(clientHint.mobile);
        clientHint.architecture = o.value("architecture").toString(clientHint.architecture);
        clientHint.bitness = o.value("bitness").toString(clientHint.bitness);
    }

    {
        auto o = root.value("languages").toObject();
        languages.js = o.value("js").toString(languages.js);
        languages.http = o.value("http").toString(languages.http);
    }

    {
        auto o = root.value("software").toObject();
        software.cookie = o.value("cookie").toString(software.cookie);
        software.java = o.value("java").toString(software.java);
        software.dnt = o.value("dnt").toString(software.dnt);
    }

    removeFont = root.value("font").toObject().value("removefont").toString(removeFont);

    {
        auto t = root.value("tls").toObject();
        tls.enableMitm = t.value("enable_mitm").toBool(tls.enableMitm);
        tls.mitmListenPort = t.value("mitm_listen_port").toInt(tls.mitmListenPort);
        tls.utlsProfile = t.value("utls_profile").toString(tls.utlsProfile);

        auto up = t.value("upstream_proxy").toObject();
        tls.upstreamProxy.protocol = normalizeUpstreamProxyProtocol(
            up.value("protocol").toString(tls.upstreamProxy.protocol),
            tls.upstreamProxy.protocol);
        tls.upstreamProxy.host = up.value("host").toString(tls.upstreamProxy.host);
        tls.upstreamProxy.port = up.value("port").toInt(tls.upstreamProxy.port);
        tls.upstreamProxy.username = up.value("username").toString(tls.upstreamProxy.username);
        tls.upstreamProxy.password = up.value("password").toString(tls.upstreamProxy.password);
        tls.http2Fingerprint = t.value("http2_fingerprint").toObject();
    }

    return true;
}

bool FingerprintConfig::saveToFile(const QString &filePath, QString *errorMsg) const
{
    // 确保父目录存在
    QFileInfo fi(filePath);
    QDir dir = fi.absoluteDir();
    if (!dir.exists() && !dir.mkpath(".")) {
        if (errorMsg) *errorMsg = QString("无法创建目录: %1").arg(dir.absolutePath());
        return false;
    }

    // 用 QSaveFile 保证原子写入(避免写一半崩溃损坏旧配置)
    QSaveFile file(filePath);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        if (errorMsg) *errorMsg = QString("无法打开文件: %1").arg(file.errorString());
        return false;
    }

    const QJsonDocument doc(toJson());
    file.write(doc.toJson(QJsonDocument::Indented));

    if (!file.commit()) {
        if (errorMsg) *errorMsg = QString("写入失败: %1").arg(file.errorString());
        return false;
    }
    return true;
}
