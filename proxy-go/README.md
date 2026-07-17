# MITM 代理服务器

一个功能完整的中间人（MITM）TLS代理服务器，支持uTLS指纹伪装和动态证书生成。

## 功能特性

- ✅ **MITM代理**：解密浏览器TLS流量，重新加密发送到目标服务器
- ✅ **动态证书**：每次启动时动态生成RootCA，为每个域名/IP实时签发证书
- ✅ **ALPN同步**：正确处理HTTP/2和HTTP/1.1协议协商
- ✅ **IP地址支持**：支持直接访问IP地址的HTTPS服务
- ✅ **性能优化**：使用ECDSA P-256算法加速证书生成
- ✅ **无协程泄漏**：正确的连接转发和资源清理
- ✅ **uTLS指纹**：支持多种浏览器指纹伪装

## 项目结构

```
d:\Go\test\
├── main.go              # 主程序，代理服务器逻辑
├── certificate.go       # 证书生成和CA管理（ECDSA P-256优化）
├── certmanager.go       # 证书管理器，缓存和配置
├── user2.json           # 配置文件（指纹、代理设置等）
├── go.mod               # Go模块依赖
├── go.sum               # Go依赖校验
└── mitm_proxy.exe       # 编译后的可执行文件
```

## 快速开始

### 1. 编译项目
```bash
go build -o mitm_proxy.exe main.go certificate.go certmanager.go
```

### 2. 运行代理
```bash
# 使用默认配置
mitm_proxy.exe -config user2.json

# 指定监听端口
mitm_proxy.exe -config user2.json -listen :8080
```

### 3. 配置浏览器
1. 打开浏览器设置
2. 配置HTTP/HTTPS代理为：`127.0.0.1:49152`（或你指定的端口）
3. 导入生成的RootCA证书到浏览器的信任存储
   - 在代理启动时，RootCA会生成并打印信息
   - 将证书添加到"受信任的根证书颁发机构"

## 配置文件说明

`user2.json` 包含以下主要配置：

```json
{
  "tls": {
    "enable_mitm": true,                    // 启用MITM功能
    "mitm_listen_port": 49152,              // 代理监听端口
    "utls_profile": "Chrome_119",           // uTLS指纹配置
    "upstream_proxy": {                     // 上游代理（可选）
      "protocol": "socks5",
      "host": "127.0.0.1",
      "port": 10808
    },
    "http2_fingerprint": {                  // HTTP/2指纹配置
      "settings_frame": { ... },
      "pseudo_header_order": [...]
    }
  }
}
```

## 技术实现

### MITM工作流程
```
浏览器 <--(TLS解密，ECDSA证书)--> Go代理 <--(uTLS加密，指纹伪装)--> 目标网站
```

### 证书系统
- **动态RootCA**：每次启动生成不同的CA证书，CommonName为"AntidetectProxyCA"
- **ECDSA P-256**：叶子证书使用ECDSA算法，比RSA快近百倍
- **统一缓存管理**：CertManager统一管理证书缓存，避免双重缓存冗余
- **缓存清理机制**：自动清理超过限制的缓存，避免内存泄漏
- **X.509规范**：IP地址正确放入IPAddresses字段，域名放入DNSNames字段

### 协议处理
- **ALPN同步**：先与服务器握手获取协议，再强制浏览器使用相同协议
- **HTTP/2支持**：正确处理HTTP/2和HTTP/1.1协商
- **连接管理**：使用优化的goForward函数避免协程泄漏

## 支持的uTLS指纹

- `Chrome_118`, `Chrome_119`（custom ClientHello）, `Chrome_120`, `Chrome_131`, `Chrome_133`
- `Chrome_106_shuffle`
- `Firefox_120`, `Firefox_105`
- `iOS_14`
- `Safari_16_0`
- `Edge_106`

## 注意事项

1. **证书信任**：首次使用需要在浏览器中信任生成的RootCA证书
2. **IP地址访问**：支持直接访问 `https://1.1.1.1` 等IP地址
3. **性能优化**：ECDSA证书生成确保高并发下的良好性能
4. **资源清理**：连接正确关闭，避免内存泄漏

## 故障排除

### 证书错误
- 确保浏览器已信任RootCA证书
- 检查证书是否过期（默认30天有效期）

### 连接失败
- 检查代理监听端口是否被占用
- 验证上游代理配置（如使用）

### 性能问题
- 启用证书缓存机制
- 使用ECDSA P-256算法优化证书生成

## 许可证

本项目仅供学习和研究用途。