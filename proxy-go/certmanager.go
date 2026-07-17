package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
)

// CertManager 管理证书的生成、缓存和提供
type CertManager struct {
	certCache    *sync.Map
	maxCacheSize int // 最大缓存条目数
	cacheSize    int // 当前缓存条目数
	sizeMu       sync.RWMutex
}

// NewCertManager 创建新的证书管理器
func NewCertManager() *CertManager {
	return &CertManager{
		certCache:    &sync.Map{},
		maxCacheSize: 1000, // 默认最大1000个条目
		cacheSize:    0,
	}
}

// GetCertificate 为指定域名获取证书（生成或从缓存获取）
func (cm *CertManager) GetCertificate(domain string) (*tls.Certificate, error) {
	// 清理域名，移除端口号
	cleanDomain := sanitizeDomain(domain)

	// 检查是否为IP地址
	isIP := net.ParseIP(cleanDomain) != nil

	// 尝试从缓存加载，如果不存在则生成并存储（原子操作，避免缓存雪崩）
	var cert *tls.Certificate
	var loaded bool

	// 使用 LoadOrStore 实现原子性操作
	value, loaded, err := cm.loadOrStore(cleanDomain, func() (*tls.Certificate, error) {
		// 检查并清理缓存（如果超过最大大小）
		cm.maybeCleanCache()

		// 生成新证书
		return GenerateFakeCert(cleanDomain)
	})

	if err != nil {
		return nil, fmt.Errorf("生成证书失败: %v", err)
	}

	cert = value

	// 打印日志
	if loaded {
		if isIP {
			log.Printf("[缓存命中] IP地址: %s", cleanDomain)
		} else {
			log.Printf("[缓存命中] 域名: %s", cleanDomain)
		}
	} else {
		if isIP {
			log.Printf("[新生成] IP地址证书: %s (ECDSA P-256)", cleanDomain)
		} else {
			log.Printf("[新生成] 域名证书: %s (ECDSA P-256)", cleanDomain)
		}
	}

	return cert, nil
}

// loadOrStore 原子性的加载或存储证书，避免并发重复生成
func (cm *CertManager) loadOrStore(domain string, generator func() (*tls.Certificate, error)) (*tls.Certificate, bool, error) {
	// 先尝试直接加载
	if cert, ok := cm.certCache.Load(domain); ok {
		return cert.(*tls.Certificate), true, nil
	}

	// 使用临时存储来避免重复生成
	// 如果多个goroutine同时到达这里，它们会竞争生成
	cert, err := generator()
	if err != nil {
		return nil, false, err
	}

	// 使用 LoadOrStore 确保只有一个证书被存储
	actual, loaded := cm.certCache.LoadOrStore(domain, cert)

	// 只有当是新存储时才更新计数器
	if !loaded {
		cm.sizeMu.Lock()
		cm.cacheSize++
		cm.sizeMu.Unlock()
	}

	return actual.(*tls.Certificate), loaded, nil
}

// GetTLSCertificateCallback 返回用于tls.Config的GetCertificate回调函数
func (cm *CertManager) GetTLSCertificateCallback() func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if hello.ServerName == "" {
			return nil, errors.New("ClientHello缺少ServerName")
		}
		return cm.GetCertificate(hello.ServerName)
	}
}

// maybeCleanCache 检查并清理缓存（如果超过最大大小）
func (cm *CertManager) maybeCleanCache() {
	cm.sizeMu.RLock()
	currentSize := cm.cacheSize
	cm.sizeMu.RUnlock()

	// 如果缓存大小超过限制，清理部分缓存
	if currentSize > cm.maxCacheSize {
		log.Printf("[缓存清理] 当前缓存大小 %d 超过最大限制 %d，开始清理", currentSize, cm.maxCacheSize)
		cm.cleanCacheLRU(500) // 清理500个最旧的条目，保留500个
	}
}

// cleanCacheLRU 清理指定数量的缓存条目（简单的LRU实现）
func (cm *CertManager) cleanCacheLRU(keepCount int) {
	entries := make([]string, 0)

	// 收集所有缓存键
	cm.certCache.Range(func(key, value interface{}) bool {
		entries = append(entries, key.(string))
		return true
	})

	// 如果条目数小于要保留的数量，不清理
	if len(entries) <= keepCount {
		return
	}

	// 简单的清理策略：删除前 N 个条目（实际项目中应该使用真正的LRU）
	removeCount := len(entries) - keepCount
	for i := 0; i < removeCount && i < len(entries); i++ {
		cm.certCache.Delete(entries[i])
	}

	// 更新缓存大小
	cm.sizeMu.Lock()
	cm.cacheSize = keepCount
	cm.sizeMu.Unlock()

	log.Printf("[缓存清理] 清理了 %d 个条目，保留 %d 个", removeCount, keepCount)
}

// ClearCache 清除所有证书缓存
func (cm *CertManager) ClearCache() {
	cm.certCache.Range(func(key, value interface{}) bool {
		cm.certCache.Delete(key)
		return true
	})

	cm.sizeMu.Lock()
	cm.cacheSize = 0
	cm.sizeMu.Unlock()

	log.Println("证书缓存已完全清除")
}

// sanitizeDomain 清理域名，移除端口号和非法字符
func sanitizeDomain(domain string) string {
	// 移除端口号
	if idx := strings.LastIndex(domain, ":"); idx != -1 {
		domain = domain[:idx]
	}

	// 移除协议前缀
	domain = strings.TrimPrefix(domain, "http://")
	domain = strings.TrimPrefix(domain, "https://")

	// 移除路径部分
	if idx := strings.Index(domain, "/"); idx != -1 {
		domain = domain[:idx]
	}

	// 移除www前缀（可选，但保留更准确）
	// domain = strings.TrimPrefix(domain, "www.")

	return strings.ToLower(domain)
}

// GetMITMConfig 返回MITM代理使用的TLS配置
func (cm *CertManager) GetMITMConfig(alpnProtocols []string) *tls.Config {
	config := &tls.Config{
		GetCertificate:     cm.GetTLSCertificateCallback(),
		InsecureSkipVerify: false, // MITM服务器需要验证
		MinVersion:         tls.VersionTLS12,
		CipherSuites: []uint16{
			// ECDSA套件（优先，支持我们生成的ECDSA证书）
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			// RSA套件（兼容性）
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		},
	}

	// 如果提供了ALPN协议列表，则设置
	if len(alpnProtocols) > 0 {
		config.NextProtos = alpnProtocols
	} else {
		// 默认支持HTTP/2和HTTP/1.1
		config.NextProtos = []string{"h2", "http/1.1"}
	}

	return config
}
