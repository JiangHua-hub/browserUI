#include "localeprofile.h"

#include <QCryptographicHash>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QtMath>
#include <QtGlobal>

#include <limits>

namespace {

quint32 hash32(const QString &text, int offset = 0)
{
    const QByteArray hash = QCryptographicHash::hash(
        QString("%1:%2").arg(offset).arg(text).toUtf8(),
        QCryptographicHash::Sha256);
    quint32 value = 0;
    for (int i = 0; i < 4 && i < hash.size(); ++i)
        value = (value << 8) | static_cast<quint8>(hash.at(i));
    return value;
}

double unitFromHash(const QString &seed, int offset)
{
    return static_cast<double>(hash32(seed, offset)) / static_cast<double>(std::numeric_limits<quint32>::max());
}

LocaleProfile fromJson(const QString &countryCode, const QJsonObject &object)
{
    LocaleProfile profile;
    profile.valid = true;
    profile.countryCode = countryCode.toUpper();
    profile.city = object.value("city").toString();
    profile.lang = object.value("lang").toString();
    profile.languagesJs = object.value("languagesJs").toString();
    profile.languagesHttp = object.value("languagesHttp").toString();
    profile.timeZone = object.value("timeZone").toString();
    profile.longitude = object.value("longitude").toDouble();
    profile.latitude = object.value("latitude").toDouble();
    profile.accuracy = object.value("accuracy").toDouble(100.0);
    profile.valid = !profile.lang.isEmpty()
                    && !profile.languagesJs.isEmpty()
                    && !profile.languagesHttp.isEmpty()
                    && !profile.timeZone.isEmpty();
    return profile;
}

QJsonObject fallbackProfiles()
{
    const QByteArray json = R"json(
{
  "US": [
    {"lang":"en-US","languagesJs":"en-US,en","languagesHttp":"en-US,en;q=0.9","timeZone":"America/New_York","city":"New York","longitude":-74.0060,"latitude":40.7128,"accuracy":120},
    {"lang":"en-US","languagesJs":"en-US,en","languagesHttp":"en-US,en;q=0.9","timeZone":"America/Chicago","city":"Chicago","longitude":-87.6298,"latitude":41.8781,"accuracy":150},
    {"lang":"en-US","languagesJs":"en-US,en","languagesHttp":"en-US,en;q=0.9","timeZone":"America/Los_Angeles","city":"Los Angeles","longitude":-118.2437,"latitude":34.0522,"accuracy":180}
  ],
  "JP": [
    {"lang":"ja-JP","languagesJs":"ja-JP,ja,en-US,en","languagesHttp":"ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7","timeZone":"Asia/Tokyo","city":"Tokyo","longitude":139.6917,"latitude":35.6895,"accuracy":120},
    {"lang":"ja-JP","languagesJs":"ja-JP,ja,en-US,en","languagesHttp":"ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7","timeZone":"Asia/Tokyo","city":"Osaka","longitude":135.5023,"latitude":34.6937,"accuracy":150}
  ],
  "GB": [
    {"lang":"en-GB","languagesJs":"en-GB,en","languagesHttp":"en-GB,en;q=0.9","timeZone":"Europe/London","city":"London","longitude":-0.1276,"latitude":51.5072,"accuracy":120},
    {"lang":"en-GB","languagesJs":"en-GB,en","languagesHttp":"en-GB,en;q=0.9","timeZone":"Europe/London","city":"Manchester","longitude":-2.2426,"latitude":53.4808,"accuracy":150}
  ],
  "DE": [
    {"lang":"de-DE","languagesJs":"de-DE,de,en","languagesHttp":"de-DE,de;q=0.9,en;q=0.8","timeZone":"Europe/Berlin","city":"Berlin","longitude":13.4050,"latitude":52.5200,"accuracy":120},
    {"lang":"de-DE","languagesJs":"de-DE,de,en","languagesHttp":"de-DE,de;q=0.9,en;q=0.8","timeZone":"Europe/Berlin","city":"Frankfurt","longitude":8.6821,"latitude":50.1109,"accuracy":150}
  ],
  "FR": [
    {"lang":"fr-FR","languagesJs":"fr-FR,fr,en","languagesHttp":"fr-FR,fr;q=0.9,en;q=0.8","timeZone":"Europe/Paris","city":"Paris","longitude":2.3522,"latitude":48.8566,"accuracy":120},
    {"lang":"fr-FR","languagesJs":"fr-FR,fr,en","languagesHttp":"fr-FR,fr;q=0.9,en;q=0.8","timeZone":"Europe/Paris","city":"Lyon","longitude":4.8357,"latitude":45.7640,"accuracy":150}
  ],
  "CA": [
    {"lang":"en-CA","languagesJs":"en-CA,en,fr-CA","languagesHttp":"en-CA,en;q=0.9,fr-CA;q=0.8","timeZone":"America/Toronto","city":"Toronto","longitude":-79.3832,"latitude":43.6532,"accuracy":150},
    {"lang":"fr-CA","languagesJs":"fr-CA,fr,en-CA,en","languagesHttp":"fr-CA,fr;q=0.9,en-CA;q=0.8,en;q=0.7","timeZone":"America/Toronto","city":"Montreal","longitude":-73.5673,"latitude":45.5017,"accuracy":150},
    {"lang":"en-CA","languagesJs":"en-CA,en,fr-CA","languagesHttp":"en-CA,en;q=0.9,fr-CA;q=0.8","timeZone":"America/Vancouver","city":"Vancouver","longitude":-123.1207,"latitude":49.2827,"accuracy":180}
  ]
}
)json";
    return QJsonDocument::fromJson(json).object();
}

QJsonObject loadProfilesObject(const QString &profilePath)
{
    QFile file(profilePath);
    if (file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        QJsonParseError error;
        const QJsonDocument doc = QJsonDocument::fromJson(file.readAll(), &error);
        if (doc.isObject())
            return doc.object();
    }
    return fallbackProfiles();
}

QList<LocaleProfile> loadCountryProfiles(const QString &countryCode,
                                         const QString &profilePath)
{
    const QString cc = countryCode.toUpper();
    const QJsonArray profiles = loadProfilesObject(profilePath).value(cc).toArray();
    QList<LocaleProfile> result;
    result.reserve(profiles.size());
    for (const QJsonValue &value : profiles) {
        LocaleProfile profile = fromJson(cc, value.toObject());
        if (profile.valid)
            result.append(profile);
    }
    return result;
}

LocaleProfile selectFromCandidates(const QList<LocaleProfile> &profiles,
                                   const QString &seed,
                                   const QString &countryCode)
{
    if (profiles.isEmpty())
        return LocaleProfile{};

    const QString cc = countryCode.toUpper();
    const int index = static_cast<int>(hash32(seed + "|" + cc) % profiles.size());
    LocaleProfile profile = profiles.at(index);
    LocaleProfileResolver::applyStableJitter(&profile, seed + "|" + cc + "|" + profile.city);
    return profile;
}

} // namespace

LocaleProfile LocaleProfileResolver::selectForCountry(const QString &countryCode,
                                                      const QString &seed,
                                                      const QString &profilePath)
{
    return selectFromCandidates(loadCountryProfiles(countryCode, profilePath),
                                seed,
                                countryCode);
}

LocaleProfile LocaleProfileResolver::selectForCountryAndTimeZone(const QString &countryCode,
                                                                 const QString &timeZone,
                                                                 const QString &seed,
                                                                 const QString &profilePath)
{
    const QString wanted = timeZone.trimmed();
    if (wanted.isEmpty())
        return LocaleProfile{};

    QList<LocaleProfile> matches;
    for (const LocaleProfile &profile : loadCountryProfiles(countryCode, profilePath)) {
        if (profile.timeZone == wanted)
            matches.append(profile);
    }

    return selectFromCandidates(matches, seed + "|" + wanted, countryCode);
}

void LocaleProfileResolver::applyStableJitter(LocaleProfile *profile,
                                             const QString &seed)
{
    if (!profile || !profile->valid)
        return;

    const double bearing = unitFromHash(seed, 1) * 2.0 * M_PI;
    const double distanceKm = 2.0 + unitFromHash(seed, 2) * 13.0;
    const double deltaLat = (distanceKm / 111.0) * qCos(bearing);
    const double latRadians = qDegreesToRadians(profile->latitude);
    const double lonScale = qMax(0.2, qCos(latRadians));
    const double deltaLon = (distanceKm / (111.0 * lonScale)) * qSin(bearing);

    profile->latitude += deltaLat;
    profile->longitude += deltaLon;
    profile->accuracy = 50.0 + unitFromHash(seed, 3) * 450.0;
}
