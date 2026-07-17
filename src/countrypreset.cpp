#include "countrypreset.h"
#include "fingerprintconfig.h"

const QList<CountryPreset> &CountryPresets::all()
{
    static const QList<CountryPreset> presets = {
        { "jp", "日本 (Japan)",
          "ja-JP,ja,en-US,en",
          "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7",
          "ja-JP", "Asia/Tokyo", "Windows" },

        { "us", "美国 (United States)",
          "en-US,en",
          "en-US,en;q=0.9",
          "en-US", "America/New_York", "Windows" },

        { "gb", "英国 (United Kingdom)",
          "en-GB,en",
          "en-GB,en;q=0.9",
          "en-GB", "Europe/London", "Windows" },

        { "de", "德国 (Germany)",
          "de-DE,de,en",
          "de-DE,de;q=0.9,en;q=0.8",
          "de-DE", "Europe/Berlin", "Windows" },

        { "fr", "法国 (France)",
          "fr-FR,fr,en",
          "fr-FR,fr;q=0.9,en;q=0.8",
          "fr-FR", "Europe/Paris", "Windows" },

        { "ca", "加拿大 (Canada)",
          "en-CA,en,fr-CA",
          "en-CA,en;q=0.9,fr-CA;q=0.8",
          "en-CA", "America/Toronto", "Windows" },

        { "local", "本机指纹",
          "", "", "", "", "" },
    };
    return presets;
}

CountryPreset CountryPresets::byCode(const QString &code)
{
    const QString normalized = code.toLower();
    for (const auto &p : all()) {
        if (p.code == normalized)
            return p;
    }
    return all().first();
}

void CountryPresets::applyLaunchOptions(const CountryPreset &preset,
                                        LaunchOptions &launch)
{
    if (preset.code == "local") {
        launch.useFingerprint = false;
        launch.useUserAgent = false;
        launch.useLang = false;
        launch.useTimeZone = false;
        launch.userAgent.clear();
        launch.lang.clear();
        launch.timeZone.clear();
        return;
    }

    launch.useFingerprint = true;
    launch.useUserAgent = true;
    launch.useLang = true;
    launch.useTimeZone = true;
    if (launch.userAgent.isEmpty()) {
        launch.userAgent =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36";
    }
    launch.lang = preset.cmdLang;
    launch.timeZone = preset.timeZone;
}

void CountryPresets::apply(const CountryPreset &preset,
                           FingerprintConfig &config,
                           LaunchOptions &launch)
{
    config.languages.js = preset.langsJs;
    config.languages.http = preset.langsHttp;
    config.clientHint.platform = preset.chPlatform;
    applyLaunchOptions(preset, launch);
}
