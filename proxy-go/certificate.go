package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// RootCA 结构体，用于管理Root证书
type RootCA struct {
	CertPath string
	KeyPath  string
	Cert     *x509.Certificate
	Key      *rsa.PrivateKey
	CertDER  []byte
	KeyDER   []byte
}

var (
	rootCA   *RootCA
	rootCAMu sync.Mutex

	// 全局叶子证书私钥（所有叶子证书复用同一把私钥，只改变证书的"壳子"）
	leafPrivateKey *ecdsa.PrivateKey
	leafKeyOnce    sync.Once
)

// GenerateDynamicRootCA 获取持久化 RootCA；首次启动时生成并保存到 certs 目录。
func GenerateDynamicRootCA() (*RootCA, error) {
	rootCAMu.Lock()
	defer rootCAMu.Unlock()

	if rootCA != nil {
		return rootCA, nil
	}

	certPath, keyPath := rootCAPaths()
	if ca, err := loadRootCA(certPath, keyPath); err == nil {
		rootCA = ca
		log.Printf("已加载持久化 Root CA: %s", certPath)
		return rootCA, nil
	} else if !os.IsNotExist(err) {
		log.Printf("加载 Root CA 失败，将重新生成: %v", err)
	}

	log.Printf("正在生成新的持久化 Root CA: %s", certPath)

	// 1. 生成 4096 位 RSA 私钥
	priv, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return nil, fmt.Errorf("生成私钥失败: %v", err)
	}

	// 2. 构造根证书模板
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, _ := rand.Int(rand.Reader, serialNumberLimit)

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "AntidetectProxyCA",
			Organization: []string{"Antidetect Proxy System"},
			Country:      []string{"CN"},
			Province:     []string{"GD"},
			Locality:     []string{"SZ"},
		},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().AddDate(2, 0, 0), // 有效期2年
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}

	// 3. 自签名生成证书
	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("创建证书失败: %v", err)
	}

	// 4. 解析证书以便后续使用
	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return nil, fmt.Errorf("解析证书失败: %v", err)
	}

	rootCA = &RootCA{
		CertPath: certPath,
		KeyPath:  keyPath,
		Cert:     cert,
		Key:      priv,
		CertDER:  derBytes,
		KeyDER:   x509.MarshalPKCS1PrivateKey(priv),
	}

	if err := saveRootCA(rootCA); err != nil {
		return nil, err
	}

	log.Printf("成功生成并保存 Root CA: %s", certPath)
	return rootCA, nil
}

// GetRootCA 获取RootCA，如果不存在则生成
func GetRootCA() (*RootCA, error) {
	if rootCA == nil {
		return GenerateDynamicRootCA()
	}
	return rootCA, nil
}

func rootCAPaths() (string, string) {
	baseDir := "."
	if exePath, err := os.Executable(); err == nil {
		baseDir = filepath.Dir(exePath)
	}
	certDir := filepath.Join(baseDir, "certs")
	return filepath.Join(certDir, "AntidetectProxyCA.pem"),
		filepath.Join(certDir, "AntidetectProxyCA.key")
}

func loadRootCA(certPath, keyPath string) (*RootCA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("invalid root CA certificate PEM: %s", certPath)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil || keyBlock.Type != "RSA PRIVATE KEY" {
		return nil, fmt.Errorf("invalid root CA key PEM: %s", keyPath)
	}

	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, err
	}

	return &RootCA{
		CertPath: certPath,
		KeyPath:  keyPath,
		Cert:     cert,
		Key:      key,
		CertDER:  certBlock.Bytes,
		KeyDER:   keyBlock.Bytes,
	}, nil
}

func saveRootCA(ca *RootCA) error {
	if ca == nil {
		return fmt.Errorf("root CA is nil")
	}
	if err := os.MkdirAll(filepath.Dir(ca.CertPath), 0755); err != nil {
		return err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.CertDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: ca.KeyDER})
	if err := os.WriteFile(ca.CertPath, certPEM, 0644); err != nil {
		return err
	}
	if err := os.WriteFile(ca.KeyPath, keyPEM, 0600); err != nil {
		return err
	}
	return nil
}

// GenerateFakeCert 为指定域名或IP地址生成伪造证书（使用ECDSA P-256加速）
// 这是一个纯粹的生成函数，不负责缓存逻辑
// 所有叶子证书复用同一把全局私钥，只改变证书的"壳子"（域名/IP）
func GenerateFakeCert(domainOrIP string) (*tls.Certificate, error) {
	// 获取RootCA
	ca, err := GetRootCA()
	if err != nil {
		return nil, fmt.Errorf("获取RootCA失败: %v", err)
	}

	// 获取或初始化全局叶子证书私钥（只生成一次）
	leafKeyOnce.Do(func() {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			log.Printf("警告：生成全局叶子私钥失败: %v，将在后续重试", err)
			return
		}
		leafPrivateKey = priv
		log.Println("全局叶子证书私钥已生成（ECDSA P-256）")
	})

	// 确保私钥已生成
	if leafPrivateKey == nil {
		return nil, fmt.Errorf("全局叶子私钥未初始化")
	}

	// 构造叶子证书模板
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, _ := rand.Int(rand.Reader, serialNumberLimit)

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   domainOrIP,
			Organization: []string{"Antidetect Proxy System"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(0, 0, 30), // 30天有效期
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageKeyAgreement,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		//SignatureAlgorithm:    x509.ECDSAWithSHA256, // 指定使用ECDSA签名算法
	}

	// 检查是否为IP地址
	if ip := net.ParseIP(domainOrIP); ip != nil {
		// IP地址：添加到IPAddresses字段
		template.IPAddresses = []net.IP{ip}
	} else {
		// 域名：添加到DNSNames字段
		template.DNSNames = []string{domainOrIP, "*." + domainOrIP} // 支持通配符
	}

	// 使用RootCA签发叶子证书（使用全局私钥）
	derBytes, err := x509.CreateCertificate(rand.Reader, &template, ca.Cert, &leafPrivateKey.PublicKey, ca.Key)
	if err != nil {
		return nil, fmt.Errorf("签发叶子证书失败: %v", err)
	}

	// 创建tls.Certificate（使用全局私钥）
	cert := &tls.Certificate{
		Certificate: [][]byte{derBytes, ca.CertDER}, // 包含叶子证书和CA证书链
		PrivateKey:  leafPrivateKey,                 // 使用全局私钥
		Leaf:        &template,
	}

	return cert, nil
}
