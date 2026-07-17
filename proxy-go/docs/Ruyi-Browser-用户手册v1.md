# Ruyi Browser（如意浏览器）使用手册

> 版本：v1.0（基于 Chromium 118 内核）
> 文档类型：产品使用手册（精简版）
> 适用平台：Windows 10 / 11（64 位）

---

## 目录

1. [产品概述](#1-产品概述)
2. [核心功能](#2-核心功能)
3. [系统架构](#3-系统架构)
4. [安装与部署](#4-安装与部署)
5. [快速开始](#5-快速开始)
6. [指纹配置详解](#6-指纹配置详解)
7. [TLS 指纹伪装与代理链路](#7-tls-指纹伪装与代理链路)
8. [典型应用场景](#8-典型应用场景)
9. [常见问题（FAQ）](#9-常见问题faq)
10. [附录](#10-附录)

---

## 1. 产品概述

**Ruyi Browser（如意浏览器）** 是一款基于 Chromium 118 深度定制的多账号防关联浏览器，通过对浏览器指纹、网络指纹、设备特征的全维度可控伪装，帮助用户在跨境电商、广告投放、数据采集、安全研究等场景下实现账号隔离、环境模拟与反检测。

与基于扩展或脚本注入的方案相比，Ruyi Browser 在 **Chromium 内核层** 实现指纹改写，配合自研的 **Go + uTLS MITM 代理**完成 TLS / HTTP/2 网络层指纹伪装，从根本上规避了 JS 层修改易被检测的问题。

### 1.1 产品亮点

- **内核级指纹伪装**：直接修改 Chromium 源码（Blink、V8、Skia 等模块），非脚本注入。
- **网络层指纹一致**：内置 uTLS MITM 代理，TLS ClientHello 与所伪装浏览器版本严格一致。
- **细粒度配置**：单一 JSON 文件即可定义完整身份画像，便于批量管理与版本控制。
- **多重隔离**：通过独立用户数据目录（`--user-data-dir`）实现账号级 Cookie / 缓存 / 历史完全隔离。
- **代理链路完整**：支持 SOCKS5 / HTTP 上游代理，并通过 PAC 文件灵活分流。
- **检测通过率高**：实测可通过 BrowserScan、AmIUnique、BrowserLeaks 等主流指纹检测平台，指纹真实度达 100%。

### 1.2 适用场景

| 场景 | 价值 |
|------|------|
| 跨境电商多店铺运营 | 防止 Amazon / eBay / TikTok Shop 因设备关联导致封号 |
| 广告投放 / 联盟营销 | Google Ads、Facebook Ads 多账号矩阵化运营 |
| Web 数据采集 | 突破基于指纹的反爬封锁，高保真模拟真实用户 |
| 安全研究 / 红队渗透 | 针对反指纹系统的对抗测试与反检测能力研究 |

### 1.3 研制内容与技术体系

本项目定位为**面向高对抗环境的内核级虚拟身份拟态系统**，旨在突破传统指纹浏览器易被探测、资源占用高、大规模管理难的瓶颈，构建具备**底层防御能力**与**高密度集群调度能力**的指纹浏览器系统。研制内容覆盖以下三大技术方向：

#### 1.3.1 基于 Chromium 源码重构的异构环境拟态引擎

深入 Chromium 内核底层进行改造，通过重构**渲染层（Skia / WebGL）**、**网络层（NetLog）** 及 **系统调用层（Syscall）**，构建端到端的指纹拟态技术栈。摒弃业界常见、易被检测的 JS 注入方案，从二进制代码层面动态拦截并替换指纹采集行为，确保虚拟身份在**显卡渲染噪点、字体列表、硬件并发数**等核心特征上具备**原生级的真实性与逻辑自洽性**。

- **渲染层改造**：在 Skia / WebGL 管线中插桩，控制 Canvas / WebGL / WebGPU 输出特征。
- **网络层改造**：在 NetLog 与 URLLoader 中改写请求语义指纹与 Client Hints。
- **系统调用层改造**：拦截 GPU、字体、硬件枚举等底层 API，提供逻辑一致的伪造视图。

#### 1.3.2 链路协议特征拟态与网络虚拟化技术

面向服务端深度包检测（DPI）带来的暴露风险，研发**链路协议拟态**技术，在应用层实现：

- **TLS 指纹（JA3 / JA4）动态拟合**：通过 uTLS 重建 ClientHello，精确匹配真实浏览器的密码套件、扩展顺序、椭圆曲线、ALPN 等握手特征。
- **HTTP/2 指纹拟合**：自定义 SETTINGS 帧参数与伪头部顺序，与所伪装浏览器版本严格一致。
- **网络虚拟化链路**：浏览器 → 本地 MITM 代理 → 上游出口代理的多级链路，实现**应用层指纹与网络层出口的解耦与精确编排**。

#### 1.3.3 高密度容器化集群调度与资源隔离架构

构建支持弹性伸缩的浏览器实例调度策略：

- **独立上下文隔离（Context Isolation）**：每个实例拥有独立的指纹配置、Cookie 环境与本地存储，物理级隔离。
- **显存资源池化**：通过 GPU 显存共享与按需分配，实现单设备上的高密度并发运行。
- **沙盒机制**：严格的进程级与文件系统级沙盒，防止账号资产泄漏与交叉污染。
- **静态管理与静默监控**：支持大规模账号资产的版本化配置、批量启停、运行状态采集，实现「**单机千面**」的矩阵运营能力。

> 三大技术方向构成「**渲染层 → 协议层 → 调度层**」自下而上的完整防御纵深，对应本手册第 [§2](#2-核心功能)、[§3](#3-系统架构)、[§7](#7-tls-指纹伪装与代理链路) 章节的具体实现。

---

## 2. 核心功能

### 2.1 浏览器层指纹（JS / DOM / Web API）

| 指纹维度 | 配置项 | 说明 |
|----------|--------|------|
| Canvas 指纹 | `canvas.noise` | 对 Canvas 渲染结果注入像素级噪声 |
| WebGL 指纹 | `webgl.vendor` / `webgl.renderer` | 自定义 GPU 厂商与渲染器字符串 |
| WebGPU 指纹 | `gpu.device` / `gpu.description` | 改写 WebGPU 适配器信息 |
| WebRTC 指纹 | `webrtc.public` / `webrtc.private` | 锁定公网与内网 IP，防 STUN 泄漏 |
| WebAudio 指纹 | `webaudio` | AudioContext 输出注入扰动 |
| ClientRects 指纹 | `clientrect.x` / `clientrect.y` | 字体位置与元素几何偏移 |
| 屏幕指纹 | `screen.*` | 自定义分辨率、色深、可用区域 |
| 字体指纹 | `font.removefont` | 移除指定字体以模拟目标系统 |
| 硬件指纹 | `hardware.concurrency` / `hardware.memory` | CPU 核心数与内存容量 |
| Touch 支持 | `mobile.touchsupport` | 触摸点数量（移动端模拟） |
| 地理位置 | `position.*` | 经纬度、海拔、精度 |
| 语言 | `languages.js` / `languages.http` | 区分 JS 层与 HTTP 头语言列表 |
| Client Hints | `clientHint.*` | 完整 UA-CH 高熵字段 |
| 软件开关 | `software.cookie` / `java` / `dnt` | Cookie、Java、DNT 头开关 |
| 端口扫描防护 | `portScan.enable` | 阻止站点本地端口探测 |

### 2.2 网络层指纹（TLS / HTTP/2）

- **TLS ClientHello**：基于 uTLS 库精确匹配 Chrome 118/120/131/133、Firefox 105/120、Safari 16、Edge 106、iOS 14 等真实浏览器握手特征。
- **HTTP/2 SETTINGS 帧**：自定义 SETTINGS 帧参数与伪头部顺序。
- **ALPN 同步**：自动与目标服务器协商一致的应用层协议（h2 / http/1.1）。

### 2.3 启动参数级隔离

- `--user-data-dir`：独立用户配置目录（账号级隔离）。
- `--user-agent`：自定义 User-Agent。
- `--lang`：系统界面语言。
- `--time-zone-for-testing`：精确到 IANA 时区（如 `Asia/Tokyo`、`America/Los_Angeles`）。
- `--proxy-pac-url`：通过 PAC 文件实现按域分流。

---

## 3. 系统架构

Ruyi Browser 采用「**浏览器内核 + 本地 MITM 代理**」双层架构：

```
┌──────────────────────────────────────────────────────────────────┐
│                       Ruyi Browser（Chromium 118）              │
│   ┌────────────────────────────────────────────────────────┐    │
│   │ Blink / V8 / Skia 内核级指纹改写（Canvas/WebGL/Audio…） │    │
│   └────────────────────────────────────────────────────────┘    │
└────────────────┬─────────────────────────────────────────────────┘
                 │ HTTPS（明文，本地）
                 ▼
┌──────────────────────────────────────────────────────────────────┐
│           Ruyi MITM Proxy（Go + uTLS，监听 127.0.0.1:49152）   │
│   • 动态生成 RootCA（ECDSA P-256），按域签发叶子证书            │
│   • 使用 uTLS 重建 ClientHello，伪装浏览器版本指纹              │
│   • HTTP/2 SETTINGS 帧与伪头部顺序定制                          │
└────────────────┬─────────────────────────────────────────────────┘
                 │ 加密 + uTLS 指纹
                 ▼
      上游代理（SOCKS5 / HTTP，可选） ──→ 目标网站
```

**链路说明**：

1. 浏览器将所有 HTTPS 请求通过 PAC 转发至本地 MITM 代理。
2. MITM 代理用动态 CA 与浏览器握手解密流量，再用 uTLS 客户端以指定指纹与目标服务器握手。
3. 流量经上游代理（如海外节点）转发至目标网站，实现「真实浏览器指纹 + 海外出口 IP」的完整伪装。

---

## 4. 安装与部署

### 4.1 软硬件要求

| 项目 | 最低 | 推荐 |
|------|------|------|
| 操作系统 | Windows 10 64 位 | Windows 11 64 位 |
| CPU | 4 核 | 8 核及以上 |
| 内存 | 8 GB | 16 GB 及以上 |
| 硬盘 | 5 GB 可用空间 | SSD 20 GB 及以上 |
| 显卡 | 支持 D3D11 的独立或集成显卡（WebGPU 检测必需） |

### 4.2 安装包内容

```
Ruyi-Browser/
├── chrome.exe                # 定制 Chromium 主程序
├── *.dll / *.pak / locales/   # Chromium 运行时
├── proxy.exe                  # MITM 代理
├── configs/
│   └── userFingerprint.json   # 默认指纹配置
└── README.md
```

### 4.3 部署步骤

1. **解压安装包**到任意目录（推荐 `C:\Ruyi-Browser\`）。
2. **首次启动 MITM 代理**：双击 `proxy.exe`，控制台会输出 RootCA 证书路径。
3. **导入 RootCA**：将生成的 CA 证书导入 Windows「受信任的根证书颁发机构」。
4. **准备指纹配置**：复制 `configs/userFingerprint.json` 并按需修改。
5. **启动浏览器**：使用启动命令（见 [§5](#5-快速开始)）。

> ⚠️ 每个独立账号建议使用独立的 `--user-data-dir`，避免历史数据交叉。

---

## 5. 快速开始

### 5.1 最简启动

```bash
chrome.exe ^
  --ruyi-file="C:/Ruyi-Browser/configs/userFingerprint.json" ^
  --user-data-dir="C:/profiles/account-01"
```

### 5.2 完整启动（含代理 + 时区 + 语言）

以下示例为「日本用户」环境：

```bash
chrome.exe ^
  --ruyi-file="C:/Ruyi-Browser/configs/userFingerprint.json" ^
  --user-data-dir="C:/profiles/jp-account-01" ^
  --proxy-pac-url="data:application/x-javascript-config;base64,ZnVuY3Rpb24gRmluZFByb3h5Rm9yVVJMKHVybCwgaG9zdCkgeyByZXR1cm4gIlBST1hZIDEyNy4wLjAuMTo0OTE1MjsgU09DS1M1IDEyNy4wLjAuMTo3OTg3OyBESVJFQ1QiOyB9" ^
  --user-agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36 Edg/118.0.0.0" ^
  --lang=ja-JP ^
  --time-zone-for-testing=Asia/Tokyo
```

上述 PAC 解码后内容：

```javascript
function FindProxyForURL(url, host) {
    return "PROXY 127.0.0.1:49152; SOCKS5 127.0.0.1:7987; DIRECT";
}
```

该 PAC 优先把流量交给本地 MITM 代理（49152），由 MITM 再走上游 SOCKS5（7987）出海。

### 5.3 启动参数速查

| 参数 | 必需 | 说明 |
|------|------|------|
| `--ruyi-file` | ✅ | 指纹配置 JSON 路径 |
| `--user-data-dir` | ✅ | 用户数据目录（账号隔离） |
| `--user-agent` | 推荐 | 自定义 UA 字符串 |
| `--lang` | 推荐 | 系统语言（如 `ja-JP`） |
| `--time-zone-for-testing` | 推荐 | IANA 时区名称 |
| `--proxy-pac-url` | 可选 | PAC 脚本（base64 内联或 URL） |
| `--enable-logging --v=1` | 调试 | 输出详细日志 |

---

## 6. 指纹配置详解

以下是一份完整的 `userFingerprint.json` 示例及逐项说明。

```json
{
  "post": "任意标识字符串（必填，否则配置不生效）",
  "portScan": { "enable": "no" },
  "canvas": { "noise": 2.0 },
  "webrtc": {
    "enable": "no",
    "public": "111.199.71.151",
    "private": "192.168.9.1"
  },
  "position": {
    "longitude": 114.92,
    "latitude": 22.17,
    "altitude": 100.0,
    "accuracy": 10.0
  },
  "webgl": {
    "vendor": "Google Inc. (NVIDIA)",
    "renderer": "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Laptop GPU (0x0000249C) Direct3D11 vs_5_0 ps_5_0, D3D11)"
  },
  "gpu": { "device": "ruyi", "description": "ruyi gpu" },
  "webaudio": 100.0,
  "clientrect": { "x": 2.0, "y": 2.0 },
  "screen": {
    "width": 1920.0, "height": 1080.0,
    "colorDepth": 24.0,
    "availWidth": 1920.0, "availHeight": 1040.0
  },
  "mobile": { "touchsupport": 0.0 },
  "hardware": { "concurrency": 16.0, "memory": 8.0 },
  "clientHint": {
    "platform": "Windows",
    "navigator.platform": "Win32",
    "platform_version": "16.0.0",
    "ua_full_version": "118.0.2592.119",
    "mobile": "?0",
    "architecture": "x64",
    "bitness": "64"
  },
  "languages": {
    "js": "zh-CN,en,en-US",
    "http": "zh-CN,zh;q=0.9,en;q=0.8"
  },
  "software": { "cookie": "yes", "java": "yes", "dnt": "no" },
  "font": { "removefont": "Segoe UI,Tahoma" },
  "tls": {
    "enable_mitm": true,
    "mitm_listen_port": 49152,
    "utls_profile": "Chrome_118",
    "upstream_proxy": {
      "protocol": "socks5",
      "host": "127.0.0.1",
      "port": 7897,
      "username": "",
      "password": ""
    },
    "http2_fingerprint": {}
  }
}
```

### 6.1 字段说明

#### post（必填）
配置文件签名标识，**任意非空字符串**。若缺失，整个 ruyi 配置不会生效。

#### canvas
- `noise`：浮点数，对 Canvas 渲染输出注入扰动幅度。`0` 表示不注入；`2.0` 为推荐值。

#### webrtc
- `enable`：`yes` / `no`，关闭后 WebRTC 完全不可用（最严格）。
- `public` / `private`：当启用时，强制 STUN 上报的公网 / 内网 IP。

#### position
地理位置 API 返回值。**应与代理出口国家一致**，否则反指纹系统会判定矛盾。

#### webgl / gpu
- `webgl.vendor` / `renderer`：**取值必须真实存在**，建议从真机抓取。
- `gpu.*`：WebGPU 适配器信息。若关闭独显，请同时启动参数加 `--enable-unsafe-webgpu`。

#### screen
屏幕分辨率与可用区域。注意 `availHeight ≤ height`，否则容易被识别。

#### clientHint
构成 `Sec-CH-UA-*` 系列头部，**必须与 `--user-agent` 协调一致**。

#### languages
- `js`：`navigator.languages` 返回值。
- `http`：`Accept-Language` 头。两者建议保持一致并匹配地区。

#### font.removefont
逗号分隔字体名列表。从可枚举字体集合中**移除**这些字体，用于模拟非 Windows 系统。

### 6.2 一致性检查清单

部署一套指纹时，请确认以下维度全部对齐：

- [ ] `--user-agent`、`clientHint.ua_full_version`、`utls_profile` 三者浏览器版本一致。
- [ ] `--lang`、`languages.js`、`languages.http` 三者地区一致。
- [ ] `--time-zone-for-testing`、`position`、上游代理出口国一致。
- [ ] `webrtc.public` 与代理出口公网 IP 一致。
- [ ] `screen` 分辨率合理（不要出现 `1000×2000` 这种异常值）。

---

## 7. TLS 指纹伪装与代理链路

### 7.1 MITM 代理工作原理

```
浏览器 ──TLS握手(本地CA)──▶ MITM代理 ──uTLS握手(目标指纹)──▶ 目标站点
        ◀──解密明文──                  ◀──解密明文──
```

- 代理启动时**动态生成 RootCA**（ECDSA P-256），CommonName 为 `AntidetectProxyCA`。
- 每次访问新域名时，按需签发叶子证书并缓存。
- 与目标服务器握手时使用 **uTLS 客户端**，ClientHello 完全复刻指定浏览器版本。

### 7.2 支持的 uTLS 指纹

| 配置值 | 对应浏览器 |
|--------|-----------|
| `Chrome_118` / `Chrome_120` | Chrome 118 / 120 |
| `Chrome_131` / `Chrome_133` | Chrome 131 / 133 |
| `Chrome_106_shuffle` | Chrome 106（扩展乱序） |
| `Firefox_105` / `Firefox_120` | Firefox 105 / 120 |
| `Safari_16_0` | Safari 16 |
| `Edge_106` | Edge 106 |
| `iOS_14` | iOS 14 Safari |

### 7.3 上游代理配置

在 `tls.upstream_proxy` 中配置：

```json
"upstream_proxy": {
  "protocol": "socks5",
  "host": "proxy.example.com",
  "port": 1080,
  "username": "user",
  "password": "pass"
}
```

目前支持 **SOCKS5**（含用户名密码鉴权）。HTTP CONNECT 代理可通过 PAC 配合多级链路实现。

### 7.4 RootCA 信任

首次运行后，使用 PowerShell（管理员）导入 CA：

```powershell
Import-Certificate -FilePath "C:\Ruyi-Browser\rootCA.crt" `
  -CertStoreLocation Cert:\LocalMachine\Root
```

或通过 GUI：`certmgr.msc` → 受信任的根证书颁发机构 → 导入。

---

## 8. 典型应用场景

### 8.1 跨境电商多店铺隔离（以 Amazon 日本站为例）

**目标**：为每个店铺账号提供「独立日本本地用户」环境。

**配置要点**：

| 维度 | 取值 |
|------|------|
| 时区 | `Asia/Tokyo` |
| 语言 | `ja-JP` |
| 上游代理 | 日本住宅 IP |
| WebRTC public | 与代理出口 IP 一致 |
| 地理位置 | 东京：`35.68, 139.76` |
| User-Agent | Edge 118 (Win64) |

**目录结构建议**：

```
C:/profiles/
├── jp-amz-shop-01/   ← 店铺 A
├── jp-amz-shop-02/   ← 店铺 B
└── jp-amz-shop-03/   ← 店铺 C
```

每个店铺一份 `userFingerprint.json` + 一个 `--user-data-dir`。

### 8.2 安全研究 / 反检测对抗测试

**场景**：评估目标系统的指纹检测能力。

**推荐流程**：

1. 准备一组对照指纹（不同版本、不同地区、不同硬件画像）。
2. 使用相同 `--user-data-dir` 但不同 `--ruyi-file` 重复访问目标。
3. 通过 BrowserScan、CreepJS 等检测页面观察一致性评分。
4. 调整 `canvas.noise`、`webgl.*`、`utls_profile` 参数迭代验证。

### 8.3 数据采集场景

- 配合自动化框架（如 Selenium / Playwright）通过 CDP 接管 Ruyi Browser。
- 启用 `--remote-debugging-port=9222` 暴露 DevTools 协议。
- 不同任务使用不同指纹配置，降低触发风控概率。

---

## 9. 常见问题（FAQ）

### Q1：BrowserScan 显示「指纹真实度」不到 100%？
答：通常是配置维度未对齐。先按 [§6.2 一致性检查清单](#62-一致性检查清单) 排查，重点确认 UA、ClientHint、TLS 指纹三者的浏览器版本是否一致。

### Q2：访问网站提示「您的连接不是私密连接」？
答：未导入 MITM 代理的 RootCA。参考 [§7.4](#74-rootca-信任)。

### Q3：WebGPU 检测失败？
答：请确保宿主机存在真实独立显卡或可用集显，并在启动参数追加 `--enable-unsafe-webgpu`。

### Q4：MITM 代理对性能有影响吗？
答：本地 MITM 在万兆环回上单连接吞吐 > 500 MB/s，证书签发使用 ECDSA P-256 比 RSA 快近百倍，日常浏览无感知。

### Q5：可以同时运行多个 Ruyi Browser 实例吗？
答：可以。每个实例使用不同的 `--user-data-dir` 即可。若需要不同的 TLS 指纹，请为每个实例启动独立的 `proxy.exe` 并修改 `mitm_listen_port`。

### Q6：是否支持 Linux / macOS？
答：当前发行版仅 Windows。Linux 版本在内部测试中。

### Q7：浏览器启动后指纹未生效？
答：检查 `userFingerprint.json` 中的 `post` 字段是否存在；缺失会导致整个 ruyi 配置被忽略。

### Q8：如何快速调试配置？
答：使用日志模式启动：

```bash
chrome.exe --enable-logging=stderr --v=1 ^
  --ruyi-file="C:/configs/test.json" ^
  --user-data-dir="C:/profiles/debug" > debug.log 2>&1
```

搜索日志中 `RuyiConfig` 关键字。

---

## 10. 附录

### 10.1 IANA 时区速查

| 地区 | 时区 |
|------|------|
| 中国大陆 | `Asia/Shanghai` |
| 香港 | `Asia/Hong_Kong` |
| 日本 | `Asia/Tokyo` |
| 新加坡 | `Asia/Singapore` |
| 美国西部 | `America/Los_Angeles` |
| 美国中部 | `America/Chicago` |
| 美国东部 | `America/New_York` |
| 英国 | `Europe/London` |
| 德国 | `Europe/Berlin` |

### 10.2 推荐的 navigator.platform 取值

```
Win32          → Windows
MacIntel       → macOS
Linux x86_64   → Linux 桌面
Linux armv81   → Android / 嵌入式
iPhone         → iOS
```

### 10.3 指纹检测平台

| 平台 | 用途 |
|------|------|
| https://www.browserscan.net/ | 综合指纹真实度评分 |
| https://amiunique.org/ | 单维度相似度统计 |
| https://browserleaks.com/ | IP / WebRTC / Canvas / 字体专项检测 |
| https://abrahamjuliot.github.io/creepjs/ | 高强度反指纹检测 |

### 10.4 配置模板下载

安装目录 `configs/` 下提供以下预设模板：

- `template-jp-edge118.json` —— 日本 / Edge 118 / Win11
- `template-us-chrome131.json` —— 美国 / Chrome 131 / Win11
- `template-hk-safari16.json` —— 香港 / Safari 16 / macOS
- `template-sg-firefox120.json` —— 新加坡 / Firefox 120 / Win10

---

**文档结束**

> 本手册仅供合法授权场景使用。用户应遵守目标平台服务条款及所在地区法律法规，由不当使用导致的后果由使用者自行承担。
