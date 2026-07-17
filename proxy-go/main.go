package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"crypto/tls"

	utls "github.com/refraction-networking/utls"
)

type profileConfig struct {
	TLS tlsProfile `json:"tls"`
}

type tlsProfile struct {
	EnableMITM     bool                `json:"enable_mitm"`
	MITMListenPort int                 `json:"mitm_listen_port"`
	UTLSProfile    string              `json:"utls_profile"`
	UpstreamProxy  upstreamProxyConfig `json:"upstream_proxy"`
	HTTP2Profile   http2Fingerprint    `json:"http2_fingerprint"`
}

type proxyServer struct {
	tlsConfig   tlsProfile
	certManager *CertManager
}

type upstreamProxyConfig struct {
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type http2Fingerprint struct {
	Mode                   string            `json:"mode"`
	Profile                string            `json:"profile"`
	Settings               map[string]uint32 `json:"settings"`
	SettingsOrder          []string          `json:"settings_order"`
	SettingsFrame          map[string]uint32 `json:"settings_frame"`
	PseudoHeaderOrder      []string          `json:"pseudo_header_order"`
	HeaderOrder            []string          `json:"header_order"`
	ConnectionWindowUpdate uint32            `json:"connection_window_update"`
}

func main() {
	configPath := flag.String("config", defaultConfigPath(), "fingerprint config path")
	listenAddr := flag.String("listen", "", "proxy listen address, example :8080")
	flag.Parse()

	appDir := appDirFromConfigPath(*configPath)
	if diagnosticPath, err := initDiagnostics(appDir); err != nil {
		log.Printf("diagnostics disabled: %v", err)
	} else {
		defer closeDiagnostics()
		log.Printf("proxy diagnostics log: %s", diagnosticPath)
	}
	writeDiagnosticEvent("info", "proxy", "start", "", "", fmt.Sprintf("config=%s", *configPath), nil)

	cfg, err := loadProfile(*configPath)
	if err != nil {
		writeDiagnosticEvent("error", "proxy", "config_load_failure", "", "", *configPath, err)
		log.Fatalf("load config failed: %v", err)
	}
	if !cfg.TLS.EnableMITM {
		writeDiagnosticEvent("error", "proxy", "mitm_disabled", "", "", *configPath, nil)
		log.Fatalf("tls.enable_mitm is false; proxy not started")
	}

	addr := strings.TrimSpace(*listenAddr)
	if addr == "" {
		if cfg.TLS.MITMListenPort > 0 {
			addr = fmt.Sprintf("127.0.0.1:%d", cfg.TLS.MITMListenPort)
		} else {
			addr = "127.0.0.1:8080"
		}
	}

	// 初始化证书管理器
	certManager := NewCertManager()
	// 预先生成RootCA
	if _, err := GetRootCA(); err != nil {
		writeDiagnosticEvent("error", "certificate", "root_ca_failure", "", "", "", err)
		log.Fatalf("生成RootCA失败: %v", err)
	}

	server := &proxyServer{
		tlsConfig:   cfg.TLS,
		certManager: certManager,
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		writeDiagnosticEvent("error", "proxy", "listen_failure", "", "", addr, err)
		log.Fatalf("listen failed: %v", err)
	}
	defer listener.Close()
	log.Printf("proxy server listening on %s (config=%s)", addr, *configPath)
	writeDiagnosticEvent("info", "proxy", "listen", "", "", addr, nil)

	for {
		conn, err := listener.Accept()
		if err != nil {
			writeDiagnosticEvent("warn", "proxy", "accept_failure", "", "", "", err)
			continue
		}
		go server.handleConnection(conn)
	}
}

func defaultConfigPath() string {
	exePath, err := os.Executable()
	if err != nil {
		return filepath.Join("configs", "userFingerprint.json")
	}
	return filepath.Join(filepath.Dir(exePath), "configs", "userFingerprint.json")
}

func loadProfile(path string) (*profileConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg profileConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (p *proxyServer) handleConnection(clientConn net.Conn) {
	defer clientConn.Close()
	reader := bufio.NewReader(clientConn)
	req, err := http.ReadRequest(reader)
	if err != nil {
		return
	}

	if req.Method == "CONNECT" {
		p.handleConnect(clientConn, req)
	} else {
		clientConn.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n"))
	}
}

func (p *proxyServer) handleConnect(clientConn net.Conn, req *http.Request) {
	// 提取主机名和端口
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	if !strings.Contains(host, ":") {
		host += ":443"
	}
	serverName := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		serverName = h
	}

	// MITM代理工作流:
	// 浏览器 <--(TLS解密)--> Go代理 <--(uTLS加密)--> 目标网站

	// 1. 先与目标服务器握手（使用uTLS指纹），获取ALPN协议
	log.Printf("开始MITM代理 %s -> %s", clientConn.RemoteAddr(), host)

	writeDiagnosticEvent("info", "proxy", "connect_start", host, "", clientConn.RemoteAddr().String(), nil)

	upstreamConn, alpnProtocols, err := p.dialWithFingerprint(host, serverName)
	if err != nil {
		log.Printf("连接到目标服务器失败: %v", err)
		writeDiagnosticEvent("error", "upstream", "connect_failure", host, "", "", err)
		clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer upstreamConn.Close()
	writeDiagnosticEvent("info", "upstream", "connect_success", host, "", "alpn="+strings.Join(alpnProtocols, ","), nil)
	log.Printf("成功连接到目标服务器: %s, ALPN协议: %v", host, alpnProtocols)

	// 2. 告诉浏览器连接已建立
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		writeDiagnosticEvent("error", "target", "connect_response_failure", host, "", "", err)
		log.Printf("向客户端发送200响应失败: %v", err)
		return
	}

	// 3. 预先为serverName生成证书（直接使用CONNECT请求中的host，不依赖SNI）
	cert, err := p.certManager.GetCertificate(serverName)
	if err != nil {
		writeDiagnosticEvent("error", "certificate", "issue_failure", host, "", "", err)
		log.Printf("生成证书失败: %v", err)
		return
	}

	// 4. 创建TLS配置，使用预先生成的证书，强制使用与服务器相同的ALPN协议
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{*cert}, // 直接使用预先生成的证书
		MinVersion:   tls.VersionTLS12,
		NextProtos:   alpnProtocols, // 使用从服务器获取的ALPN协议
	}

	// 将原始连接升级为TLS连接（面对浏览器）
	mitmConn := tls.Server(clientConn, tlsConfig)
	if err := mitmConn.Handshake(); err != nil {
		writeDiagnosticEvent("error", "tls", "browser_handshake_failure", host, "", "", err)
		log.Printf("与浏览器TLS握手失败: %v", err)
		return
	}
	log.Printf("与浏览器TLS握手成功，目标: %s, 协商协议: %s",
		serverName, mitmConn.ConnectionState().NegotiatedProtocol)

	writeDiagnosticEvent("info", "tls", "browser_handshake_success", host, "", "protocol="+mitmConn.ConnectionState().NegotiatedProtocol, nil)

	if mitmConn.ConnectionState().NegotiatedProtocol == "h2" && p.http2ReplayEnabled() {
		log.Printf("HTTP/2 replay enabled for %s", host)
		writeDiagnosticEvent("info", "http2_replay", "connection_start", host, "", "", nil)
		if err := p.serveHTTP2Replay(mitmConn, upstreamConn); err != nil && err != io.EOF {
			log.Printf("HTTP/2 replay error: %v", err)
			writeDiagnosticEvent("error", "http2_replay", "connection_failure", host, "", "", err)
		}
		log.Printf("MITM代理连接关闭: %s", host)
		return
	}

	// 4. 双向转发数据，使用改进的goForward函数避免协程泄漏
	log.Printf("开始数据转发: 浏览器 <--> 目标服务器")
	writeDiagnosticEvent("info", "proxy", "tcp_forward_start", host, "", "protocol="+mitmConn.ConnectionState().NegotiatedProtocol, nil)
	if err := goForward(mitmConn, upstreamConn); err != nil && err != io.EOF {
		writeDiagnosticEvent("error", "target", "tunnel_failure", host, "", "", err)
		log.Printf("数据转发错误: %v", err)
	}
	log.Printf("MITM代理连接关闭: %s", host)
}

// dialWithFingerprint 使用uTLS指纹连接到目标服务器，返回连接和协商的ALPN协议
func (p *proxyServer) dialWithFingerprint(addr string, serverName string) (net.Conn, []string, error) {
	return p.dialWithFingerprintALPN(addr, serverName, []string{"h2", "http/1.1"})
}

func (p *proxyServer) dialWithFingerprintALPN(addr string, serverName string, nextProtos []string) (net.Conn, []string, error) {
	rawConn, err := p.dialTarget(addr)
	if err != nil {
		return nil, nil, err
	}

	clientHelloProfile, err := clientHelloProfileFromProfile(p.tlsConfig.UTLSProfile)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}

	// 设置ALPN协议支持（HTTP/2和HTTP/1.1）
	utlsConfig := &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
		NextProtos:         nextProtos,
	}

	utlsConn := utls.UClient(rawConn, utlsConfig, clientHelloProfile.id)
	if clientHelloProfile.customSpec != nil {
		spec, err := clientHelloProfile.customSpec(nextProtos)
		if err != nil {
			_ = rawConn.Close()
			return nil, nil, err
		}
		if err := utlsConn.ApplyPreset(&spec); err != nil {
			_ = rawConn.Close()
			return nil, nil, err
		}
	}

	if err := utlsConn.Handshake(); err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}

	// 获取协商的ALPN协议
	alpnProtocols := []string{}
	alpnProtocols = browserALPNProtocols(utlsConn.ConnectionState().NegotiatedProtocol)

	return utlsConn, alpnProtocols, nil
}

func (p *proxyServer) http2ReplayEnabled() bool {
	mode := strings.ToLower(strings.TrimSpace(p.tlsConfig.HTTP2Profile.Mode))
	return mode == "" || mode == "auto" || mode == "replay" || mode == "enabled"
}

func browserALPNProtocols(negotiated string) []string {
	negotiated = strings.TrimSpace(negotiated)
	if negotiated == "h2" || negotiated == "http/1.1" {
		return []string{negotiated}
	}
	return []string{"http/1.1"}
}

func (p *proxyServer) dialTarget(addr string) (net.Conn, error) {
	up := p.tlsConfig.UpstreamProxy
	protocol := strings.ToLower(strings.TrimSpace(up.Protocol))
	if strings.TrimSpace(up.Host) == "" || up.Port <= 0 {
		return net.DialTimeout("tcp", addr, 15*time.Second)
	}

	if protocol == "socks" || protocol == "socks5" {
		return dialViaSocks5(up, addr, 15*time.Second)
	}
	if protocol == "http" || protocol == "http1" {
		return dialViaHTTPProxy(up, addr, 15*time.Second)
	}

	return nil, fmt.Errorf("unsupported upstream_proxy.protocol: %s", up.Protocol)
}

type clientHelloProfile struct {
	id         utls.ClientHelloID
	customSpec func([]string) (utls.ClientHelloSpec, error)
}

func clientHelloIDFromProfile(profile string) (utls.ClientHelloID, error) {
	helloProfile, err := clientHelloProfileFromProfile(profile)
	if err != nil {
		return utls.ClientHelloID{}, err
	}
	return helloProfile.id, nil
}

func clientHelloProfileFromProfile(profile string) (clientHelloProfile, error) {
	p := strings.TrimSpace(profile)
	if p == "" {
		return clientHelloProfile{}, fmt.Errorf("utls_profile is required")
	}
	normalized := strings.ToLower(strings.ReplaceAll(p, "-", "_"))
	switch normalized {
	case "chrome_118":
		return clientHelloProfile{id: utls.HelloChrome_120}, nil
	case "chrome_119":
		return clientHelloProfile{id: utls.HelloCustom, customSpec: chrome119ClientHelloSpecWithALPN}, nil
	case "chrome_120":
		return clientHelloProfile{id: utls.HelloChrome_120}, nil
	case "chrome_131":
		return clientHelloProfile{id: utls.HelloChrome_131}, nil
	case "chrome_133":
		return clientHelloProfile{id: utls.HelloChrome_133}, nil
	case "chrome_106_shuffle":
		return clientHelloProfile{id: utls.HelloChrome_106_Shuffle}, nil
	case "firefox_120":
		return clientHelloProfile{id: utls.HelloFirefox_120}, nil
	case "firefox_105":
		return clientHelloProfile{id: utls.HelloFirefox_105}, nil
	case "ios_14":
		return clientHelloProfile{id: utls.HelloIOS_14}, nil
	case "safari_16_0":
		return clientHelloProfile{id: utls.HelloSafari_16_0}, nil
	case "edge_106":
		return clientHelloProfile{id: utls.HelloEdge_106}, nil
	default:
		return clientHelloProfile{}, fmt.Errorf("unsupported utls_profile: %s", profile)
	}
}

func chrome119ClientHelloSpec() (utls.ClientHelloSpec, error) {
	return chrome119ClientHelloSpecWithALPN([]string{"h2", "http/1.1"})
}

func chrome119ClientHelloSpecWithALPN(alpnProtocols []string) (utls.ClientHelloSpec, error) {
	if len(alpnProtocols) == 0 {
		alpnProtocols = []string{"h2", "http/1.1"}
	}
	extensions := []utls.TLSExtension{
		&utls.UtlsGREASEExtension{},
		&utls.SNIExtension{},
		&utls.ExtendedMasterSecretExtension{},
		&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient},
		&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
			utls.GREASE_PLACEHOLDER,
			utls.X25519Kyber768Draft00,
			utls.X25519,
			utls.CurveP256,
			utls.CurveP384,
		}},
		&utls.SupportedPointsExtension{SupportedPoints: []byte{0x00}},
		&utls.SessionTicketExtension{},
		&utls.ALPNExtension{AlpnProtocols: alpnProtocols},
		&utls.StatusRequestExtension{},
		&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
			utls.ECDSAWithP256AndSHA256,
			utls.PSSWithSHA256,
			utls.PKCS1WithSHA256,
			utls.ECDSAWithP384AndSHA384,
			utls.PSSWithSHA384,
			utls.PKCS1WithSHA384,
			utls.PSSWithSHA512,
			utls.PKCS1WithSHA512,
		}},
		&utls.SCTExtension{},
		&utls.KeyShareExtension{KeyShares: []utls.KeyShare{
			{Group: utls.CurveID(utls.GREASE_PLACEHOLDER), Data: []byte{0}},
			{Group: utls.X25519Kyber768Draft00},
			{Group: utls.X25519},
		}},
		&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
		&utls.SupportedVersionsExtension{Versions: []uint16{
			utls.GREASE_PLACEHOLDER,
			utls.VersionTLS13,
			utls.VersionTLS12,
		}},
		&utls.UtlsCompressCertExtension{Algorithms: []utls.CertCompressionAlgo{
			utls.CertCompressionBrotli,
		}},
	}
	if stringSliceContains(alpnProtocols, "h2") {
		extensions = append(extensions, &utls.ApplicationSettingsExtension{SupportedProtocols: []string{"h2"}})
	}
	extensions = append(extensions,
		&utls.UtlsGREASEExtension{},
		&utls.UtlsPaddingExtension{GetPaddingLen: utls.BoringPaddingStyle},
	)

	return utls.ClientHelloSpec{
		CipherSuites: []uint16{
			utls.GREASE_PLACEHOLDER,
			utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			utls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			utls.TLS_RSA_WITH_AES_128_CBC_SHA,
			utls.TLS_RSA_WITH_AES_256_CBC_SHA,
		},
		CompressionMethods: []byte{0x00},
		Extensions:         utls.ShuffleChromeTLSExtensions(extensions),
	}, nil
}

func stringSliceContains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func dialViaSocks5(cfg upstreamProxyConfig, targetAddr string, timeout time.Duration) (net.Conn, error) {
	proxyAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		_ = conn.Close()
		return nil, err
	}

	useAuth := strings.TrimSpace(cfg.Username) != "" || strings.TrimSpace(cfg.Password) != ""
	methods := []byte{0x00}
	if useAuth {
		methods = []byte{0x00, 0x02}
	}
	greeting := []byte{0x05, byte(len(methods))}
	greeting = append(greeting, methods...)
	if _, err := conn.Write(greeting); err != nil {
		_ = conn.Close()
		return nil, err
	}

	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if reply[0] != 0x05 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5: invalid version: %d", reply[0])
	}
	switch reply[1] {
	case 0x00:
	case 0x02:
		if err := socks5UserPassAuth(conn, cfg.Username, cfg.Password); err != nil {
			_ = conn.Close()
			return nil, err
		}
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("socks5: unsupported auth method: %d", reply[1])
	}

	host, port, err := net.SplitHostPort(targetAddr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5: invalid target port: %s", port)
	}

	req := bytes.NewBuffer(nil)
	req.WriteByte(0x05)
	req.WriteByte(0x01)
	req.WriteByte(0x00)
	ip := net.ParseIP(host)
	if ip4 := ip.To4(); ip4 != nil {
		req.WriteByte(0x01)
		req.Write(ip4)
	} else if ip6 := ip.To16(); ip6 != nil && strings.Contains(host, ":") {
		req.WriteByte(0x04)
		req.Write(ip6)
	} else {
		if len(host) > 255 {
			_ = conn.Close()
			return nil, fmt.Errorf("socks5: host too long")
		}
		req.WriteByte(0x03)
		req.WriteByte(byte(len(host)))
		req.WriteString(host)
	}
	req.WriteByte(byte(portNum >> 8))
	req.WriteByte(byte(portNum))

	if _, err := conn.Write(req.Bytes()); err != nil {
		_ = conn.Close()
		return nil, err
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5: connect failed, code=%d", head[1])
	}

	addrLen := 0
	switch head[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			_ = conn.Close()
			return nil, err
		}
		addrLen = int(lb[0])
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("socks5: invalid atyp=%d", head[3])
	}
	drop := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, drop); err != nil {
		_ = conn.Close()
		return nil, err
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func socks5UserPassAuth(conn net.Conn, username, password string) error {
	if len(username) > 255 || len(password) > 255 {
		return fmt.Errorf("socks5: username/password too long")
	}
	req := bytes.NewBuffer(nil)
	req.WriteByte(0x01)
	req.WriteByte(byte(len(username)))
	req.WriteString(username)
	req.WriteByte(byte(len(password)))
	req.WriteString(password)
	if _, err := conn.Write(req.Bytes()); err != nil {
		return err
	}

	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return err
	}
	if resp[0] != 0x01 || resp[1] != 0x00 {
		return fmt.Errorf("socks5: authentication failed")
	}
	return nil
}

func dialViaHTTPProxy(cfg upstreamProxyConfig, targetAddr string, timeout time.Duration) (net.Conn, error) {
	proxyAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		_ = conn.Close()
		return nil, err
	}

	var request bytes.Buffer
	request.WriteString("CONNECT ")
	request.WriteString(targetAddr)
	request.WriteString(" HTTP/1.1\r\nHost: ")
	request.WriteString(targetAddr)
	request.WriteString("\r\nProxy-Connection: Keep-Alive\r\n")
	if strings.TrimSpace(cfg.Username) != "" || strings.TrimSpace(cfg.Password) != "" {
		token := base64.StdEncoding.EncodeToString([]byte(cfg.Username + ":" + cfg.Password))
		request.WriteString("Proxy-Authorization: Basic ")
		request.WriteString(token)
		request.WriteString("\r\n")
	}
	request.WriteString("\r\n")

	if _, err := conn.Write(request.Bytes()); err != nil {
		_ = conn.Close()
		return nil, err
	}

	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("http proxy connect failed: %s", resp.Status)
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// goForward 实现正确的双向连接转发，避免协程泄漏
func goForward(conn1 net.Conn, conn2 net.Conn) error {
	errChan := make(chan error, 2)

	// 定义一个接口来捕获具有 CloseWrite 方法的连接 (如 *tls.Conn)
	type closeWriter interface {
		CloseWrite() error
	}

	go func() {
		_, err := io.Copy(conn2, conn1)
		if cw, ok := conn2.(closeWriter); ok {
			cw.CloseWrite()
		} else {
			conn2.Close()
		}
		errChan <- err
	}()

	go func() {
		_, err := io.Copy(conn1, conn2)
		if cw, ok := conn1.(closeWriter); ok {
			cw.CloseWrite()
		} else {
			conn1.Close()
		}
		errChan <- err
	}()

	err1 := <-errChan
	err2 := <-errChan

	conn1.Close()
	conn2.Close()

	if err1 != nil && err1 != io.EOF {
		return err1
	}
	if err2 != nil && err2 != io.EOF {
		return err2
	}
	return nil
}
