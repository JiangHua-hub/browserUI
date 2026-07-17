#ifndef LOCALEPROFILE_H
#define LOCALEPROFILE_H

#include <QList>
#include <QString>

struct LocaleProfile {
    bool valid = false;
    QString countryCode;
    QString city;
    QString lang;
    QString languagesJs;
    QString languagesHttp;
    QString timeZone;
    double longitude = 0.0;
    double latitude = 0.0;
    double accuracy = 100.0;
};

class LocaleProfileResolver
{
public:
    static LocaleProfile selectForCountry(const QString &countryCode,
                                          const QString &seed,
                                          const QString &profilePath);
    static LocaleProfile selectForCountryAndTimeZone(const QString &countryCode,
                                                     const QString &timeZone,
                                                     const QString &seed,
                                                     const QString &profilePath);
    static void applyStableJitter(LocaleProfile *profile,
                                  const QString &seed);
};

#endif // LOCALEPROFILE_H
