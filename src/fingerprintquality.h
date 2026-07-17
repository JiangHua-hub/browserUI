#ifndef FINGERPRINTQUALITY_H
#define FINGERPRINTQUALITY_H

#include <QJsonArray>
#include <QJsonObject>
#include <QString>

struct FingerprintQualityMetadata {
    QString id;
    QString file;
    QString platform;
    QString deviceClass;
    QString chromeVersion;
    QString utlsProfile;
    QString userAgent;
};

struct FingerprintQualityResult {
    QString status = "quarantined";
    int score = 0;
    QJsonArray issues;
    QString coreSignature;

    QJsonObject toJson() const;
    bool isDisplayable() const;
};

class FingerprintQualityChecker
{
public:
    static FingerprintQualityResult checkFile(const QString &filePath,
                                              const FingerprintQualityMetadata &metadata,
                                              QString *errorMsg = nullptr);
    static FingerprintQualityResult checkJson(const QJsonObject &root,
                                              const FingerprintQualityMetadata &metadata);
    static bool isDisplayableQuality(const QJsonObject &quality);
    static QString coreSignature(const QJsonObject &root,
                                 const FingerprintQualityMetadata &metadata);
};

#endif // FINGERPRINTQUALITY_H
