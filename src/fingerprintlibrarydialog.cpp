#include "fingerprintlibrarydialog.h"
#include "fingerprintquality.h"

#include <QComboBox>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFormLayout>
#include <QHeaderView>
#include <QAbstractItemView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QSet>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>
#include <QtGlobal>

#include <algorithm>

namespace {

QString profileDisplayName(const FingerprintLibraryProfile &profile)
{
    const QString location = QString("%1 %2")
        .arg(profile.country, profile.city).trimmed();
    return QString("%1 | %2 | %3 | %4")
        .arg(location, profile.platform, profile.chromeVersion, profile.id);
}

int chromeMajorVersion(const QString &version)
{
    bool ok = false;
    const int major = version.section('.', 0, 0).toInt(&ok);
    return ok ? major : 0;
}

int tlsChromeMajorVersion(const QString &utlsProfile)
{
    bool ok = false;
    const int major = utlsProfile.section('_', -1).toInt(&ok);
    return ok ? major : 0;
}

QTableWidgetItem *readonlyItem(const QString &text)
{
    auto *item = new QTableWidgetItem(text);
    item->setFlags(item->flags() & ~Qt::ItemIsEditable);
    return item;
}

} // namespace

FingerprintLibraryDialog::FingerprintLibraryDialog(const QString &libraryDir,
                                                   const QString &preferredCountryCode,
                                                   const QString &preferredTimeZone,
                                                   const QString &preferredLanguage,
                                                   QWidget *parent)
    : QDialog(parent),
      m_libraryDir(libraryDir),
      m_preferredCountryCode(preferredCountryCode.toUpper()),
      m_preferredTimeZone(preferredTimeZone),
      m_preferredLanguage(preferredLanguage)
{
    setWindowTitle(tr("指纹检索"));
    resize(980, 560);

    buildUi();
    loadIndex();
    refreshResults();
}

FingerprintLibraryProfile FingerprintLibraryDialog::selectedProfile() const
{
    return m_selected;
}

void FingerprintLibraryDialog::buildUi()
{
    auto *root = new QVBoxLayout(this);

    auto *filters = new QFormLayout;
    m_countryCombo = new QComboBox(this);
    m_platformCombo = new QComboBox(this);
    m_deviceCombo = new QComboBox(this);
    m_searchEdit = new QLineEdit(this);

    m_countryCombo->addItem(tr("全部国家/地区"), QString());
    m_platformCombo->addItem(tr("全部平台"), QString());
    m_platformCombo->addItem("Windows", "Windows");
    m_platformCombo->addItem("macOS", "macOS");
    m_platformCombo->addItem("Linux", "Linux");
    m_platformCombo->addItem("Android", "Android");

    m_deviceCombo->addItem(tr("桌面优先"), "desktop");
    m_deviceCombo->addItem(tr("全部设备"), QString());
    m_deviceCombo->addItem("Android", "mobile");

    m_searchEdit->setPlaceholderText(tr("按国家、城市、时区、语言、Chrome 版本或 ID 搜索"));

    filters->addRow(tr("国家/地区"), m_countryCombo);
    filters->addRow(tr("平台"), m_platformCombo);
    filters->addRow(tr("设备类型"), m_deviceCombo);
    filters->addRow(tr("关键字"), m_searchEdit);
    root->addLayout(filters);

    m_summaryLabel = new QLabel(this);
    root->addWidget(m_summaryLabel);

    m_table = new QTableWidget(this);
    m_table->setColumnCount(10);
    m_table->setHorizontalHeaderLabels({
        tr("评分"), tr("国家/地区"), tr("城市"), tr("时区"), tr("语言"),
        tr("平台"), tr("Chrome"), tr("屏幕"), tr("CPU/内存"), tr("ID")
    });
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->horizontalHeader()->setStretchLastSection(true);
    m_table->verticalHeader()->setVisible(false);
    m_table->setColumnHidden(0, false);
    root->addWidget(m_table, 1);

    auto *buttons = new QDialogButtonBox(this);
    auto *applyButton = buttons->addButton(tr("应用指纹"), QDialogButtonBox::AcceptRole);
    buttons->addButton(QDialogButtonBox::Cancel);
    root->addWidget(buttons);

    connect(m_countryCombo, qOverload<int>(&QComboBox::currentIndexChanged),
            this, &FingerprintLibraryDialog::refreshResults);
    connect(m_platformCombo, qOverload<int>(&QComboBox::currentIndexChanged),
            this, &FingerprintLibraryDialog::refreshResults);
    connect(m_deviceCombo, qOverload<int>(&QComboBox::currentIndexChanged),
            this, &FingerprintLibraryDialog::refreshResults);
    connect(m_searchEdit, &QLineEdit::textChanged,
            this, &FingerprintLibraryDialog::refreshResults);
    connect(applyButton, &QPushButton::clicked,
            this, &FingerprintLibraryDialog::acceptSelected);
    connect(buttons, &QDialogButtonBox::rejected,
            this, &FingerprintLibraryDialog::reject);
    connect(m_table, &QTableWidget::itemDoubleClicked,
            this, [this](QTableWidgetItem *) { acceptSelected(); });
}

void FingerprintLibraryDialog::loadIndex()
{
    QFile file(QDir(m_libraryDir).filePath("index.json"));
    if (!file.open(QIODevice::ReadOnly)) {
        QMessageBox::warning(this, tr("加载失败"),
            tr("无法读取指纹库索引:\n%1").arg(QDir::toNativeSeparators(file.fileName())));
        return;
    }

    QJsonParseError parseError;
    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll(), &parseError);
    if (!doc.isObject()) {
        QMessageBox::warning(this, tr("加载失败"),
            tr("指纹库索引 JSON 解析失败:\n%1").arg(parseError.errorString()));
        return;
    }

    QSet<QString> seenCountries;
    QList<QPair<QString, QString>> countries;
    const QJsonArray profiles = doc.object().value("profiles").toArray();
    for (const QJsonValue &value : profiles) {
        const QJsonObject o = value.toObject();
        FingerprintLibraryProfile profile;
        profile.id = o.value("id").toString();
        profile.file = o.value("file").toString();
        profile.countryCode = o.value("countryCode").toString().toUpper();
        profile.country = o.value("country").toString();
        profile.city = o.value("city").toString();
        profile.timeZone = o.value("timeZone").toString();
        profile.language = o.value("language").toString();
        profile.platform = o.value("platform").toString();
        profile.deviceClass = o.value("deviceClass").toString();
        profile.chromeVersion = o.value("chromeVersion").toString();
        profile.utlsProfile = o.value("utlsProfile").toString();
        profile.screen = o.value("screen").toString();
        profile.hardwareConcurrency = o.value("hardwareConcurrency").toInt();
        profile.deviceMemoryGb = o.value("deviceMemoryGb").toInt();
        profile.userAgent = o.value("userAgent").toString();
        profile.cmdLang = o.value("cmdLang").toString(profile.language);
        const QJsonObject quality = o.value("quality").toObject();
        profile.qualityStatus = quality.value("status").toString();
        profile.qualityScore = quality.value("score").toInt(-1);
        const QJsonArray qualityIssues = quality.value("issues").toArray();
        for (const QJsonValue &issueValue : qualityIssues) {
            const QString code = issueValue.toObject().value("code").toString();
            if (!code.isEmpty())
                profile.qualityIssues.append(code);
        }
        const QJsonObject scoreHints = o.value("scoreHints").toObject();
        profile.timezoneMatchesCountry = scoreHints.value("timezoneMatchesCountry").toBool();
        profile.languageMatchesCountry = scoreHints.value("languageMatchesCountry").toBool();
        profile.uaClientHintConsistent = scoreHints.value("uaClientHintConsistent").toBool();
        profile.desktopChromeRecommended = scoreHints.value("desktopChromeRecommended").toBool();

        if (profile.id.isEmpty() || profile.file.isEmpty())
            continue;

        if (profile.qualityScore < 0) {
            FingerprintQualityMetadata metadata;
            metadata.id = profile.id;
            metadata.file = profile.file;
            metadata.platform = profile.platform;
            metadata.deviceClass = profile.deviceClass;
            metadata.chromeVersion = profile.chromeVersion;
            metadata.utlsProfile = profile.utlsProfile;
            metadata.userAgent = profile.userAgent;
            const FingerprintQualityResult qualityResult =
                FingerprintQualityChecker::checkFile(
                    QDir(m_libraryDir).filePath(profile.file),
                    metadata);
            profile.qualityStatus = qualityResult.status;
            profile.qualityScore = qualityResult.score;
        }

        if (profile.qualityStatus != "verified" && profile.qualityScore < 80)
            continue;

        m_profiles.append(profile);

        if (!seenCountries.contains(profile.countryCode)) {
            seenCountries.insert(profile.countryCode);
            countries.append({ profile.countryCode,
                QString("%1 (%2)").arg(profile.country, profile.countryCode) });
        }
    }

    std::sort(countries.begin(), countries.end(),
              [](const auto &a, const auto &b) { return a.second < b.second; });
    for (const auto &country : countries)
        m_countryCombo->addItem(country.second, country.first);

    if (!m_preferredCountryCode.isEmpty()) {
        const int index = m_countryCombo->findData(m_preferredCountryCode);
        if (index >= 0)
            m_countryCombo->setCurrentIndex(index);
    }
}

void FingerprintLibraryDialog::refreshResults()
{
    const QString countryCode = selectedCountryCode();
    const QString platform = selectedPlatform();
    const QString deviceClass = selectedDeviceClass();
    const QString keyword = m_searchEdit->text().trimmed();

    QList<FingerprintLibraryProfile> candidates;
    for (FingerprintLibraryProfile profile : m_profiles) {
        if (profile.qualityStatus != "verified" && profile.qualityScore < 80)
            continue;
        if (!countryCode.isEmpty() && profile.countryCode != countryCode)
            continue;
        if (!platform.isEmpty() && profile.platform != platform)
            continue;
        if (!deviceClass.isEmpty() && profile.deviceClass != deviceClass)
            continue;

        const QString haystack = QString("%1 %2 %3 %4 %5 %6 %7 %8")
            .arg(profile.id, profile.countryCode, profile.country, profile.city,
                 profile.timeZone, profile.language, profile.platform,
                 profile.chromeVersion);
        if (!keyword.isEmpty()
            && !haystack.contains(keyword, Qt::CaseInsensitive)) {
            continue;
        }

        profile.score = scoreProfile(profile);
        candidates.append(profile);
    }

    std::sort(candidates.begin(), candidates.end(),
              [](const FingerprintLibraryProfile &a,
                 const FingerprintLibraryProfile &b) {
                  if (a.score != b.score)
                      return a.score > b.score;
                  if (a.qualityScore != b.qualityScore)
                      return a.qualityScore > b.qualityScore;
                  if (a.deviceClass != b.deviceClass)
                      return a.deviceClass == "desktop";
                  return a.id < b.id;
              });

    const int shown = qMin(10, candidates.size());
    m_table->setRowCount(shown);
    for (int row = 0; row < shown; ++row) {
        const auto &profile = candidates[row];
        auto *idItem = readonlyItem(profile.id);
        idItem->setData(Qt::UserRole, profile.id);

        m_table->setItem(row, 0, readonlyItem(QString("%1/%2")
            .arg(profile.qualityScore)
            .arg(profile.qualityStatus)));
        m_table->setItem(row, 1, readonlyItem(QString("%1 (%2)")
            .arg(profile.country, profile.countryCode)));
        m_table->setItem(row, 2, readonlyItem(profile.city));
        m_table->setItem(row, 3, readonlyItem(profile.timeZone));
        m_table->setItem(row, 4, readonlyItem(profile.language));
        m_table->setItem(row, 5, readonlyItem(QString("%1/%2")
            .arg(profile.platform, profile.deviceClass)));
        m_table->setItem(row, 6, readonlyItem(profile.chromeVersion));
        m_table->setItem(row, 7, readonlyItem(profile.screen));
        m_table->setItem(row, 8, readonlyItem(QString("%1/%2GB")
            .arg(profile.hardwareConcurrency)
            .arg(profile.deviceMemoryGb)));
        m_table->setItem(row, 9, idItem);
    }
    m_table->resizeColumnsToContents();

    QString summary = tr("匹配 %1 条,展示 Top %2。双击一行可直接应用。")
        .arg(candidates.size())
        .arg(shown);
    if (!m_preferredCountryCode.isEmpty())
        summary += tr(" 已优先推荐当前出口国家/地区: %1。").arg(m_preferredCountryCode);
    m_summaryLabel->setText(summary);
}

void FingerprintLibraryDialog::acceptSelected()
{
    const int row = m_table->currentRow();
    if (row < 0) {
        QMessageBox::information(this, tr("请选择指纹"), tr("请先选择一条指纹。"));
        return;
    }

    const QTableWidgetItem *idItem = m_table->item(row, 9);
    if (!idItem)
        return;

    const QString id = idItem->data(Qt::UserRole).toString();
    for (const auto &profile : m_profiles) {
        if (profile.id == id) {
            m_selected = profile;
            accept();
            return;
        }
    }
}

int FingerprintLibraryDialog::scoreProfile(const FingerprintLibraryProfile &profile) const
{
    int score = qBound(0, profile.qualityScore, 100);
    const QString countryCode = selectedCountryCode();
    if (!m_preferredCountryCode.isEmpty() && profile.countryCode == m_preferredCountryCode)
        score += 70;
    else if (!countryCode.isEmpty() && profile.countryCode == countryCode)
        score += 55;

    if (!m_preferredTimeZone.isEmpty() && profile.timeZone == m_preferredTimeZone)
        score += 25;
    else if (profile.timezoneMatchesCountry)
        score += 20;

    if (!m_preferredLanguage.isEmpty()
        && (profile.language == m_preferredLanguage || profile.cmdLang == m_preferredLanguage))
        score += 20;
    else if (profile.languageMatchesCountry)
        score += 15;

    if (profile.uaClientHintConsistent)
        score += 15;

    const int chromeMajor = chromeMajorVersion(profile.chromeVersion);
    const int tlsMajor = tlsChromeMajorVersion(profile.utlsProfile);
    if (chromeMajor > 0 && chromeMajor == tlsMajor)
        score += 10;

    return score;
}

QString FingerprintLibraryDialog::selectedCountryCode() const
{
    return m_countryCombo->currentData().toString();
}

QString FingerprintLibraryDialog::selectedPlatform() const
{
    return m_platformCombo->currentData().toString();
}

QString FingerprintLibraryDialog::selectedDeviceClass() const
{
    return m_deviceCombo->currentData().toString();
}
