#ifndef COUNTRYPRESET_H
#define COUNTRYPRESET_H

#include <QString>
#include <QList>

class FingerprintConfig;

// 启动命令行级别的指纹参数(独立于 ruyi-file 里的 JSON)
struct LaunchOptions {
    QString userAgent =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36";
    QString lang     = "ja-JP";
    QString timeZone = "Asia/Tokyo";
    bool useFingerprint = true;
    bool useUserAgent = true;
    bool useLang = true;
    bool useTimeZone = true;
};

// 一个国家预设:同时承载“写进 JSON 的语言”和“命令行的 lang/time-zone”
struct CountryPreset {
    QString code;          // 内部标识,如 "jp";同时对应 fingerprints/<code>.json
    QString displayName;   // 显示名,如 "日本 (Japan)"
    QString langsJs;       // -> JSON languages.js
    QString langsHttp;     // -> JSON languages.http
    QString cmdLang;       // -> --lang
    QString timeZone;      // -> --time-zone-for-testing
    QString chPlatform = "Windows"; // clientHint.platform,可按需扩展
};

class CountryPresets
{
public:
    // 所有内置预设(日本/中国/美国/英国...)
    static const QList<CountryPreset> &all();

    // 按 code 查找;未命中返回第一个(默认)
    static CountryPreset byCode(const QString &code);

    // 只同步命令行参数。MainWindow 切换预设时使用这个函数,保持现有行为:
    // 语言 JSON 字段仍以 fingerprints/<code>.json 文件内容为准。
    static void applyLaunchOptions(const CountryPreset &preset,
                                   LaunchOptions &launch);

    // 联动核心:把某国预设一次性应用到 JSON 模型 + 启动参数
    // 这样 UI 只需调用一次,两处数据源永远保持一致。
    static void apply(const CountryPreset &preset,
                      FingerprintConfig &config,
                      LaunchOptions &launch);
};

#endif // COUNTRYPRESET_H
