#ifndef FINGERPRINTLIBRARYDIALOG_H
#define FINGERPRINTLIBRARYDIALOG_H

#include <QDialog>
#include <QList>
#include <QString>
#include <QStringList>

class QComboBox;
class QLabel;
class QLineEdit;
class QTableWidget;

struct FingerprintLibraryProfile {
    QString id;
    QString file;
    QString countryCode;
    QString country;
    QString city;
    QString timeZone;
    QString language;
    QString platform;
    QString deviceClass;
    QString chromeVersion;
    QString utlsProfile;
    QString screen;
    QString userAgent;
    QString cmdLang;
    QString qualityStatus;
    QStringList qualityIssues;
    int hardwareConcurrency = 0;
    int deviceMemoryGb = 0;
    int score = 0;
    int qualityScore = -1;
    bool timezoneMatchesCountry = false;
    bool languageMatchesCountry = false;
    bool uaClientHintConsistent = false;
    bool desktopChromeRecommended = false;
};

class FingerprintLibraryDialog : public QDialog
{
    Q_OBJECT

public:
    explicit FingerprintLibraryDialog(const QString &libraryDir,
                                      const QString &preferredCountryCode = QString(),
                                      const QString &preferredTimeZone = QString(),
                                      const QString &preferredLanguage = QString(),
                                      QWidget *parent = nullptr);

    FingerprintLibraryProfile selectedProfile() const;

private:
    void loadIndex();
    void buildUi();
    void refreshResults();
    void acceptSelected();
    int scoreProfile(const FingerprintLibraryProfile &profile) const;
    QString selectedCountryCode() const;
    QString selectedPlatform() const;
    QString selectedDeviceClass() const;

    QString m_libraryDir;
    QString m_preferredCountryCode;
    QString m_preferredTimeZone;
    QString m_preferredLanguage;
    QList<FingerprintLibraryProfile> m_profiles;
    FingerprintLibraryProfile m_selected;

    QComboBox *m_countryCombo = nullptr;
    QComboBox *m_platformCombo = nullptr;
    QComboBox *m_deviceCombo = nullptr;
    QLineEdit *m_searchEdit = nullptr;
    QTableWidget *m_table = nullptr;
    QLabel *m_summaryLabel = nullptr;
};

#endif // FINGERPRINTLIBRARYDIALOG_H
