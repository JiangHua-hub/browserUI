#ifndef IPINFO_H
#define IPINFO_H

#include <QString>
#include "fingerprintconfig.h"   // UpstreamProxyConfig

// ipinfo.io 返回的地理信息
struct IpInfo {
    bool    valid     = false;
    bool    hasLoc    = false;
    QString ip;
    QString country;    // ISO 国家码,如 "JP"
    QString city;
    QString region;
    double  latitude  = 0.0;
    double  longitude = 0.0;
    QString timezone;   // 如 "Asia/Tokyo"
};

class IpInfoResolver
{
public:
    // 通过指定上游代理查询 ipinfo.io 出口 IP 信息。
    // proxyEnabled=false 时直连。timeoutMs 为总超时。
    // 失败时 valid=false,errorMsg 带原因。
    static IpInfo query(const UpstreamProxyConfig &proxy,
                        bool proxyEnabled,
                        int timeoutMs,
                        QString *errorMsg = nullptr);

    // 国家码 -> 语言设置(js / http Accept-Language / 命令行 --lang)
    static void languagesForCountry(const QString &country,
                                    QString *js,
                                    QString *http,
                                    QString *lang);
};

#endif // IPINFO_H
