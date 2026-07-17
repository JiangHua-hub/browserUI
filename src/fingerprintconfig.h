#ifndef FINGERPRINTCONFIG_H
#define FINGERPRINTCONFIG_H

#include <QString>
#include <QJsonObject>
#include <QJsonDocument>

// 与 JSON 模板 1:1 映射的嵌套结构体。
// 说明:模板里形如 2.0 / 100.0 的字段在 C++ 中用 double 承载。
// QJsonDocument 会把 2.0 序列化成 2(数值等价,合法 JSON),
// 内核侧按浮点解析不受影响,无需特殊处理。

struct WebRtcConfig {
    QString enable     = "no";
    QString publicIp   = "111.199.71.151";
    QString privateIp  = "192.168.9.1";
};

struct PositionConfig {
    double longitude = 114.92;
    double latitude  = 22.17;
    double altitude  = 100.0;
    double accuracy  = 10.0;
};

struct WebglConfig {
    QString vendor   = "Google Inc. (NVIDIA)";
    QString renderer = "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Laptop GPU "
                       "(0x0000249C) Direct3D11 vs_5_0 ps_5_0, D3D11)";
};

struct GpuConfig {
    QString device      = "ruyi";
    QString description = "ruyi gpu";
};

struct ScreenConfig {
    double width       = 1000.0;
    double height      = 2000.0;
    double colorDepth  = 9.0;
    double availWidth  = 900.0;
    double availHeight = 900.0;
};

struct HardwareConfig {
    double concurrency = 16.0;
    double memory      = 8.0;
};
struct ClientHintConfig {
    QString platform        = "Windows";
    QString navigatorPlat   = "Win32";       // 序列化为 "navigator.platform"
    QString platformVersion = "16.0.0";
    QString uaFullVersion   = "119.0.6045.123";
    QString mobile          = "?0";
    QString architecture    = "x64";
    QString bitness         = "64";
};

struct LanguagesConfig {
    QString js   = "zh-CN,en,en-US";
    QString http = "zh-CN,zh;q=0.9,en;q=0.8,en-GB;q=0.7,en-US;q=0.6";
};

struct SoftwareConfig {
    QString cookie = "yes";
    QString java   = "yes";
    QString dnt    = "no";
};

struct UpstreamProxyConfig {
    QString protocol = "socks5";
    QString host     = "127.0.0.1";
    int     port     = 10808;
    QString username = "";
    QString password = "";
};

struct TlsConfig {
    bool                enableMitm     = true;
    int                 mitmListenPort = 49152;
    QString             utlsProfile    = "Chrome_119";
    UpstreamProxyConfig upstreamProxy;
    QJsonObject         http2Fingerprint;
    // http2_fingerprint 模板里为空对象,预留;为空时序列化成 {}
};

// 顶层聚合模型
class FingerprintConfig
{
public:
    FingerprintConfig() = default;

    // 一些标量/简单字段直接平铺
    QString post        = "Ruyi Education bilibili: https://space.bilibili.com/172381477";
    QString portScanEnable = "no";
    double  canvasNoise = 2.0;
    double  webaudio    = 100.0;
    double  clientrectX = 2.0;
    double  clientrectY = 2.0;
    double  touchsupport = 3.0;
    QString removeFont  = "Segoe UI,Tahoma";

    WebRtcConfig     webrtc;
    PositionConfig   position;
    WebglConfig      webgl;
    GpuConfig        gpu;
    ScreenConfig     screen;
    HardwareConfig   hardware;
    ClientHintConfig clientHint;
    LanguagesConfig  languages;
    SoftwareConfig   software;
    TlsConfig        tls;

    // 序列化为完整 QJsonObject(严格遵循模板结构与嵌套)
    QJsonObject toJson() const;

    static QString normalizeUpstreamProxyProtocol(const QString &protocol,
                                                  const QString &fallback = "socks5");

    // 从 JSON 对象加载;供文件加载和 UI 状态恢复复用
    bool loadFromJson(const QJsonObject &root, QString *errorMsg = nullptr);

    // 从 JSON 文件加载;成功返回 true,失败时 errorMsg 带原因
    bool loadFromFile(const QString &filePath, QString *errorMsg = nullptr);

    // 写入 userFingerprint.json;成功返回 true,失败时 errorMsg 带原因
    bool saveToFile(const QString &filePath, QString *errorMsg = nullptr) const;
};

#endif // FINGERPRINTCONFIG_H
