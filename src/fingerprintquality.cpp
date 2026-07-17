#include "fingerprintquality.h"

#include <QCryptographicHash>
#include <QFile>
#include <QJsonDocument>
#include <QList>
#include <QRegularExpression>
#include <QStringList>
#include <QtGlobal>

namespace {

struct Issue {
    QString code;
    QString severity;
    QString message;
    int penalty = 0;
};

QJsonObject issueToJson(const Issue &issue)
{
    return QJsonObject{
        {"code", issue.code},
        {"severity", issue.severity},
        {"message", issue.message}
    };
}

bool hasPath(const QJsonObject &root, std::initializer_list<const char *> path)
{
    QJsonValue value(root);
    for (const char *part : path) {
        if (!value.isObject())
            return false;
        value = value.toObject().value(QString::fromLatin1(part));
        if (value.isUndefined() || value.isNull())
            return false;
    }
    return true;
}

QString stringPath(const QJsonObject &root,
                   std::initializer_list<const char *> path,
                   const QString &fallback = QString())
{
    QJsonValue value(root);
    for (const char *part : path) {
        if (!value.isObject())
            return fallback;
        value = value.toObject().value(QString::fromLatin1(part));
        if (value.isUndefined() || value.isNull())
            return fallback;
    }
    return value.toString(fallback);
}

double numberPath(const QJsonObject &root,
                  std::initializer_list<const char *> path,
                  double fallback = 0.0)
{
    QJsonValue value(root);
    for (const char *part : path) {
        if (!value.isObject())
            return fallback;
        value = value.toObject().value(QString::fromLatin1(part));
        if (value.isUndefined() || value.isNull())
            return fallback;
    }
    return value.toDouble(fallback);
}

int chromeMajorFromText(const QString &text)
{
    QRegularExpression re(R"(Chrome[_/](\d+))");
    auto match = re.match(text);
    if (!match.hasMatch())
        return 0;

    bool ok = false;
    const int major = match.captured(1).toInt(&ok);
    return ok ? major : 0;
}

int majorFromVersion(const QString &version)
{
    bool ok = false;
    const int major = version.section('.', 0, 0).toInt(&ok);
    return ok ? major : 0;
}

QString platformFromUa(const QString &ua)
{
    if (ua.contains("Android", Qt::CaseInsensitive))
        return "Android";
    if (ua.contains("Windows NT", Qt::CaseInsensitive))
        return "Windows";
    if (ua.contains("Macintosh", Qt::CaseInsensitive)
        || ua.contains("Mac OS X", Qt::CaseInsensitive))
        return "macOS";
    if (ua.contains("Linux", Qt::CaseInsensitive)
        || ua.contains("X11", Qt::CaseInsensitive))
        return "Linux";
    return QString();
}

bool isDocOrPrivateIp(const QString &ip)
{
    const QStringList parts = ip.split('.');
    if (parts.size() != 4)
        return false;

    bool ok = false;
    const int a = parts[0].toInt(&ok);
    if (!ok) return false;
    const int b = parts[1].toInt(&ok);
    if (!ok) return false;
    const int c = parts[2].toInt(&ok);
    if (!ok) return false;

    if (a == 10 || a == 127 || a == 0)
        return true;
    if (a == 172 && b >= 16 && b <= 31)
        return true;
    if (a == 192 && b == 168)
        return true;
    if (a == 169 && b == 254)
        return true;
    if (a == 192 && b == 0 && c == 2)
        return true;
    if (a == 198 && b == 51 && c == 100)
        return true;
    if (a == 203 && b == 0 && c == 113)
        return true;
    return false;
}

bool looksLikeWindowsWebgl(const QString &renderer)
{
    return renderer.contains("Direct3D", Qt::CaseInsensitive)
           || renderer.contains("D3D", Qt::CaseInsensitive)
           || renderer.contains("SwiftShader", Qt::CaseInsensitive);
}

bool looksLikeAndroidWebgl(const QString &renderer)
{
    return renderer.contains("Adreno", Qt::CaseInsensitive)
           || renderer.contains("Mali", Qt::CaseInsensitive)
           || renderer.contains("PowerVR", Qt::CaseInsensitive)
           || renderer.contains("OpenGL ES", Qt::CaseInsensitive);
}

QString normalizedPlatform(const FingerprintQualityMetadata &metadata,
                           const QJsonObject &root)
{
    if (!metadata.platform.isEmpty())
        return metadata.platform;
    const QString clientPlatform = stringPath(root, {"clientHint", "platform"});
    if (!clientPlatform.isEmpty())
        return clientPlatform;
    return platformFromUa(metadata.userAgent);
}

void addIssue(QList<Issue> *issues,
              const QString &code,
              const QString &severity,
              const QString &message,
              int penalty)
{
    issues->append({code, severity, message, penalty});
}

} // namespace

QJsonObject FingerprintQualityResult::toJson() const
{
    QJsonObject object;
    object["status"] = status;
    object["score"] = score;
    object["issues"] = issues;
    object["coreSignature"] = coreSignature;
    return object;
}

bool FingerprintQualityResult::isDisplayable() const
{
    return status == "verified" || score >= 80;
}

FingerprintQualityResult FingerprintQualityChecker::checkFile(
    const QString &filePath,
    const FingerprintQualityMetadata &metadata,
    QString *errorMsg)
{
    QFile file(filePath);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        if (errorMsg)
            *errorMsg = file.errorString();
        FingerprintQualityResult result;
        result.issues.append(issueToJson({"FILE_READ_FAILED", "critical",
            QString("Cannot read fingerprint file: %1").arg(file.errorString()), 100}));
        return result;
    }

    QJsonParseError parseError;
    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll(), &parseError);
    if (!doc.isObject()) {
        if (errorMsg)
            *errorMsg = parseError.errorString();
        FingerprintQualityResult result;
        result.issues.append(issueToJson({"JSON_PARSE_FAILED", "critical",
            QString("Invalid JSON: %1").arg(parseError.errorString()), 100}));
        return result;
    }

    return checkJson(doc.object(), metadata);
}

FingerprintQualityResult FingerprintQualityChecker::checkJson(
    const QJsonObject &root,
    const FingerprintQualityMetadata &metadata)
{
    QList<Issue> issues;

    const QList<QStringList> requiredPaths = {
        {"canvas", "noise"},
        {"webrtc", "enable"},
        {"webrtc", "public"},
        {"webrtc", "private"},
        {"position", "longitude"},
        {"position", "latitude"},
        {"webgl", "vendor"},
        {"webgl", "renderer"},
        {"gpu", "device"},
        {"gpu", "description"},
        {"clientrect", "x"},
        {"clientrect", "y"},
        {"screen", "width"},
        {"screen", "height"},
        {"screen", "colorDepth"},
        {"screen", "availWidth"},
        {"screen", "availHeight"},
        {"mobile", "touchsupport"},
        {"hardware", "concurrency"},
        {"hardware", "memory"},
        {"clientHint", "platform"},
        {"clientHint", "navigator.platform"},
        {"clientHint", "ua_full_version"},
        {"clientHint", "mobile"},
        {"clientHint", "architecture"},
        {"clientHint", "bitness"},
        {"languages", "js"},
        {"languages", "http"},
        {"software", "cookie"},
        {"software", "java"},
        {"software", "dnt"},
        {"tls", "enable_mitm"},
        {"tls", "mitm_listen_port"},
        {"tls", "utls_profile"},
        {"tls", "upstream_proxy"},
        {"tls", "http2_fingerprint"}
    };

    for (const QStringList &path : requiredPaths) {
        std::initializer_list<const char *> empty;
        Q_UNUSED(empty);
        QJsonValue value(root);
        bool ok = true;
        for (const QString &part : path) {
            if (!value.isObject()) {
                ok = false;
                break;
            }
            value = value.toObject().value(part);
            if (value.isUndefined() || value.isNull()) {
                ok = false;
                break;
            }
        }
        if (!ok) {
            addIssue(&issues, "SCHEMA_MISSING_FIELD", "critical",
                     QString("Missing required field: %1").arg(path.join('.')), 35);
        }
    }

    const QString ua = metadata.userAgent;
    const QString clientPlatform = stringPath(root, {"clientHint", "platform"});
    const QString platform = normalizedPlatform(metadata, root);
    const QString uaPlatform = platformFromUa(ua);
    const QString navigatorPlatform = stringPath(root, {"clientHint", "navigator.platform"});
    const QString mobile = stringPath(root, {"clientHint", "mobile"});
    const QString renderer = stringPath(root, {"webgl", "renderer"});
    const QString publicIp = stringPath(root, {"webrtc", "public"});
    const int uaMajor = chromeMajorFromText(ua);
    const int clientMajor = majorFromVersion(stringPath(root, {"clientHint", "ua_full_version"}));
    const int tlsMajor = chromeMajorFromText(stringPath(root, {"tls", "utls_profile"},
                                           metadata.utlsProfile));

    if (!uaPlatform.isEmpty() && !platform.isEmpty()
        && uaPlatform.compare(platform, Qt::CaseInsensitive) != 0) {
        addIssue(&issues, "UA_PLATFORM_MISMATCH", "critical",
                 QString("UA platform %1 conflicts with platform %2")
                     .arg(uaPlatform, platform), 35);
    }

    if (!clientPlatform.isEmpty() && !platform.isEmpty()
        && clientPlatform.compare(platform, Qt::CaseInsensitive) != 0) {
        addIssue(&issues, "CLIENT_HINT_PLATFORM_MISMATCH", "critical",
                 QString("Client Hint platform %1 conflicts with metadata platform %2")
                     .arg(clientPlatform, platform), 35);
    }

    if (platform == "Windows" && !navigatorPlatform.startsWith("Win")) {
        addIssue(&issues, "NAVIGATOR_PLATFORM_MISMATCH", "medium",
                 "Windows profile should use Win32/Win64 navigator.platform", 10);
    } else if (platform == "macOS" && navigatorPlatform != "MacIntel") {
        addIssue(&issues, "NAVIGATOR_PLATFORM_MISMATCH", "medium",
                 "macOS Chrome normally reports MacIntel navigator.platform", 10);
    } else if (platform == "Linux" && !navigatorPlatform.contains("Linux")) {
        addIssue(&issues, "NAVIGATOR_PLATFORM_MISMATCH", "medium",
                 "Linux profile should report a Linux navigator.platform", 10);
    } else if (platform == "Android" && !navigatorPlatform.contains("Linux")) {
        addIssue(&issues, "NAVIGATOR_PLATFORM_MISMATCH", "medium",
                 "Android Chrome normally reports Linux-based navigator.platform", 10);
    }

    if (uaMajor > 0 && clientMajor > 0 && uaMajor != clientMajor) {
        addIssue(&issues, "UA_CLIENT_HINT_VERSION_MISMATCH", "critical",
                 QString("UA Chrome %1 conflicts with Client Hint Chrome %2")
                     .arg(uaMajor).arg(clientMajor), 35);
    }
    if (uaMajor > 0 && tlsMajor > 0 && uaMajor != tlsMajor) {
        addIssue(&issues, "UA_TLS_VERSION_MISMATCH", "critical",
                 QString("UA Chrome %1 conflicts with TLS profile Chrome %2")
                     .arg(uaMajor).arg(tlsMajor), 35);
    }

    const double width = numberPath(root, {"screen", "width"});
    const double height = numberPath(root, {"screen", "height"});
    const double touch = numberPath(root, {"mobile", "touchsupport"});
    const bool isMobile = platform == "Android" || metadata.deviceClass == "mobile";

    if (isMobile) {
        if (mobile != "?1")
            addIssue(&issues, "MOBILE_FLAG_MISMATCH", "critical",
                     "Mobile profile should use clientHint.mobile ?1", 35);
        if (touch < 1)
            addIssue(&issues, "TOUCH_SUPPORT_MISMATCH", "critical",
                     "Mobile profile should expose touch support", 35);
        if (width > 900 || height < 500)
            addIssue(&issues, "MOBILE_SCREEN_UNUSUAL", "medium",
                     "Mobile screen dimensions are outside common CSS pixel ranges", 10);
    } else {
        if (mobile == "?1")
            addIssue(&issues, "MOBILE_FLAG_MISMATCH", "critical",
                     "Desktop profile should use clientHint.mobile ?0", 35);
        if (width > 0 && width < 800)
            addIssue(&issues, "DESKTOP_SCREEN_UNUSUAL", "medium",
                     "Desktop screen width is unusually small", 10);
        if (touch > 5)
            addIssue(&issues, "DESKTOP_TOUCH_UNUSUAL", "low",
                     "Desktop touch support is unusually high", 4);
    }

    if (platform == "Windows" && !looksLikeWindowsWebgl(renderer)) {
        addIssue(&issues, "WEBGL_PLATFORM_MISMATCH", "medium",
                 "Windows WebGL renderer should usually be ANGLE/Direct3D", 10);
    } else if ((platform == "macOS" || platform == "Linux" || platform == "Android")
               && renderer.contains("Direct3D", Qt::CaseInsensitive)) {
        addIssue(&issues, "WEBGL_PLATFORM_MISMATCH", "critical",
                 QString("%1 WebGL renderer should not expose Direct3D").arg(platform), 35);
    }
    if (platform == "Android" && !looksLikeAndroidWebgl(renderer)) {
        addIssue(&issues, "WEBGL_ANDROID_RENDERER_UNUSUAL", "medium",
                 "Android WebGL renderer is not a common mobile GPU renderer", 10);
    }

    const double concurrency = numberPath(root, {"hardware", "concurrency"});
    const double memory = numberPath(root, {"hardware", "memory"});
    if (concurrency < 1 || concurrency > 64) {
        addIssue(&issues, "HARDWARE_CONCURRENCY_RANGE", "medium",
                 "hardware.concurrency is outside the common range", 10);
    }
    if (memory < 1 || memory > 64) {
        addIssue(&issues, "HARDWARE_MEMORY_RANGE", "medium",
                 "hardware.memory is outside the common range", 10);
    }

    if (isDocOrPrivateIp(publicIp)) {
        addIssue(&issues, "WEBRTC_PUBLIC_RESERVED_IP", "high",
                 "webrtc.public is a private or documentation-reserved IP; align it before launch", 20);
    }

    const QString jsLanguages = stringPath(root, {"languages", "js"});
    const QString httpLanguages = stringPath(root, {"languages", "http"});
    if (!jsLanguages.isEmpty() && !httpLanguages.isEmpty()) {
        const QString primaryJs = jsLanguages.section(',', 0, 0).trimmed();
        const QString primaryHttp = httpLanguages.section(',', 0, 0).trimmed();
        if (!primaryJs.isEmpty()
            && !primaryHttp.isEmpty()
            && primaryJs.compare(primaryHttp, Qt::CaseInsensitive) != 0) {
            addIssue(&issues, "LANGUAGE_HEADER_MISMATCH", "medium",
                     "languages.js primary language differs from languages.http", 10);
        }
    }

    int score = 100;
    QJsonArray issueArray;
    bool hasCritical = false;
    bool hasHigh = false;
    for (const Issue &issue : issues) {
        score -= issue.penalty;
        issueArray.append(issueToJson(issue));
        hasCritical = hasCritical || issue.severity == "critical";
        hasHigh = hasHigh || issue.severity == "high";
    }
    score = qBound(0, score, 100);

    FingerprintQualityResult result;
    result.score = score;
    result.issues = issueArray;
    result.coreSignature = coreSignature(root, metadata);
    if (score < 60 || hasCritical)
        result.status = "quarantined";
    else if (score >= 90 && !hasHigh)
        result.status = "verified";
    else
        result.status = "warning";

    return result;
}

bool FingerprintQualityChecker::isDisplayableQuality(const QJsonObject &quality)
{
    const QString status = quality.value("status").toString();
    const int score = quality.value("score").toInt(-1);
    return status == "verified" || score >= 80;
}

QString FingerprintQualityChecker::coreSignature(
    const QJsonObject &root,
    const FingerprintQualityMetadata &metadata)
{
    const QString raw = QStringList{
        normalizedPlatform(metadata, root).toLower(),
        QString::number(chromeMajorFromText(metadata.userAgent)),
        stringPath(root, {"webgl", "vendor"}).toLower(),
        stringPath(root, {"webgl", "renderer"}).toLower(),
        QString::number(numberPath(root, {"hardware", "concurrency"})),
        QString::number(numberPath(root, {"hardware", "memory"})),
        QString::number(numberPath(root, {"screen", "width"})),
        QString::number(numberPath(root, {"screen", "height"})),
        QString::number(numberPath(root, {"screen", "colorDepth"})),
        QString::number(numberPath(root, {"webaudio"})),
        QString::number(numberPath(root, {"clientrect", "x"})),
        QString::number(numberPath(root, {"clientrect", "y"})),
        QString::number(numberPath(root, {"canvas", "noise"}))
    }.join('|');

    return QString::fromLatin1(QCryptographicHash::hash(
        raw.toUtf8(), QCryptographicHash::Sha256).toHex());
}
