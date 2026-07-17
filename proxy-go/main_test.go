package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func TestClientHelloIDFromProfile(t *testing.T) {
	tests := []struct {
		name    string
		profile string
		want    utls.ClientHelloID
	}{
		{name: "chrome119UsesCustomSpec", profile: "Chrome_119", want: utls.HelloCustom},
		{name: "hyphenNormalization", profile: "chrome-119", want: utls.HelloCustom},
		{name: "trimAndCaseNormalization", profile: " Chrome_131 ", want: utls.HelloChrome_131},
		{name: "firefox", profile: "firefox_120", want: utls.HelloFirefox_120},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := clientHelloIDFromProfile(tt.profile)
			if err != nil {
				t.Fatalf("clientHelloIDFromProfile(%q) returned error: %v", tt.profile, err)
			}
			if got.Str() != tt.want.Str() {
				t.Fatalf("clientHelloIDFromProfile(%q) = %q, want %q", tt.profile, got.Str(), tt.want.Str())
			}
		})
	}
}

func TestClientHelloProfileFromProfile(t *testing.T) {
	tests := []struct {
		name       string
		profile    string
		wantID     utls.ClientHelloID
		wantCustom bool
	}{
		{name: "chrome119", profile: "Chrome_119", wantID: utls.HelloCustom, wantCustom: true},
		{name: "chrome120", profile: "Chrome_120", wantID: utls.HelloChrome_120},
		{name: "firefox", profile: "Firefox_120", wantID: utls.HelloFirefox_120},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := clientHelloProfileFromProfile(tt.profile)
			if err != nil {
				t.Fatalf("clientHelloProfileFromProfile(%q) returned error: %v", tt.profile, err)
			}
			if got.id.Str() != tt.wantID.Str() {
				t.Fatalf("id = %q, want %q", got.id.Str(), tt.wantID.Str())
			}
			if hasCustom := got.customSpec != nil; hasCustom != tt.wantCustom {
				t.Fatalf("customSpec set = %v, want %v", hasCustom, tt.wantCustom)
			}
		})
	}
}

func TestChrome119ClientHelloSpec(t *testing.T) {
	spec, err := chrome119ClientHelloSpec()
	if err != nil {
		t.Fatalf("chrome119ClientHelloSpec returned error: %v", err)
	}
	if !reflect.DeepEqual(spec.CompressionMethods, []byte{0x00}) {
		t.Fatalf("CompressionMethods = %v, want [0]", spec.CompressionMethods)
	}

	curves := findExtension[*utls.SupportedCurvesExtension](t, spec, "supported_curves")
	wantCurves := []utls.CurveID{
		utls.CurveID(utls.GREASE_PLACEHOLDER),
		utls.X25519Kyber768Draft00,
		utls.X25519,
		utls.CurveP256,
		utls.CurveP384,
	}
	if !reflect.DeepEqual(curves.Curves, wantCurves) {
		t.Fatalf("curves = %#v, want %#v", curves.Curves, wantCurves)
	}

	keyShare := findExtension[*utls.KeyShareExtension](t, spec, "key_share")
	gotKeyShareGroups := make([]utls.CurveID, 0, len(keyShare.KeyShares))
	for _, keyShare := range keyShare.KeyShares {
		gotKeyShareGroups = append(gotKeyShareGroups, keyShare.Group)
	}
	wantKeyShareGroups := []utls.CurveID{
		utls.CurveID(utls.GREASE_PLACEHOLDER),
		utls.X25519Kyber768Draft00,
		utls.X25519,
	}
	if !reflect.DeepEqual(gotKeyShareGroups, wantKeyShareGroups) {
		t.Fatalf("key share groups = %#v, want %#v", gotKeyShareGroups, wantKeyShareGroups)
	}

	alpn := findExtension[*utls.ALPNExtension](t, spec, "alpn")
	if !reflect.DeepEqual(alpn.AlpnProtocols, []string{"h2", "http/1.1"}) {
		t.Fatalf("ALPN = %#v, want h2/http1.1", alpn.AlpnProtocols)
	}
	alps := findExtension[*utls.ApplicationSettingsExtension](t, spec, "application_settings")
	if !reflect.DeepEqual(alps.SupportedProtocols, []string{"h2"}) {
		t.Fatalf("ALPS = %#v, want h2", alps.SupportedProtocols)
	}

	for _, ext := range spec.Extensions {
		if _, ok := ext.(*utls.GREASEEncryptedClientHelloExtension); ok {
			t.Fatal("Chrome 119 spec must not include Chrome 120 ECH GREASE extension")
		}
	}
}

func findExtension[T any](t *testing.T, spec utls.ClientHelloSpec, name string) T {
	t.Helper()
	for _, ext := range spec.Extensions {
		if typed, ok := ext.(T); ok {
			return typed
		}
	}
	var zero T
	t.Fatalf("missing %s extension", name)
	return zero
}

func TestClientHelloIDFromProfileRejectsInvalidValues(t *testing.T) {
	for _, profile := range []string{"", "  ", "Chrome_999"} {
		if _, err := clientHelloIDFromProfile(profile); err == nil {
			t.Fatalf("clientHelloIDFromProfile(%q) succeeded, want error", profile)
		}
	}
}

func TestLoadProfileParsesTLSAndHTTP2Fingerprint(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "profile.json")
	configJSON := []byte(`{
		"tls": {
			"enable_mitm": true,
			"mitm_listen_port": 49152,
			"utls_profile": "Chrome_119",
			"upstream_proxy": {
				"protocol": "http",
				"host": "127.0.0.1",
				"port": 10809,
				"username": "user",
				"password": "pass"
			},
			"http2_fingerprint": {
				"settings_frame": {
					"HEADER_TABLE_SIZE": 65536,
					"ENABLE_PUSH": 0,
					"INITIAL_WINDOW_SIZE": 6291456
				},
				"pseudo_header_order": [":method", ":authority", ":scheme", ":path"]
			}
		}
	}`)
	if err := os.WriteFile(configPath, configJSON, 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := loadProfile(configPath)
	if err != nil {
		t.Fatalf("loadProfile returned error: %v", err)
	}

	if !cfg.TLS.EnableMITM {
		t.Fatal("EnableMITM = false, want true")
	}
	if cfg.TLS.MITMListenPort != 49152 {
		t.Fatalf("MITMListenPort = %d, want 49152", cfg.TLS.MITMListenPort)
	}
	if cfg.TLS.UTLSProfile != "Chrome_119" {
		t.Fatalf("UTLSProfile = %q, want Chrome_119", cfg.TLS.UTLSProfile)
	}
	if cfg.TLS.UpstreamProxy.Protocol != "http" || cfg.TLS.UpstreamProxy.Port != 10809 {
		t.Fatalf("UpstreamProxy = %+v, want HTTP proxy on 10809", cfg.TLS.UpstreamProxy)
	}

	wantSettings := map[string]uint32{
		"HEADER_TABLE_SIZE":   65536,
		"ENABLE_PUSH":         0,
		"INITIAL_WINDOW_SIZE": 6291456,
	}
	if !reflect.DeepEqual(cfg.TLS.HTTP2Profile.SettingsFrame, wantSettings) {
		t.Fatalf("SettingsFrame = %#v, want %#v", cfg.TLS.HTTP2Profile.SettingsFrame, wantSettings)
	}
	wantPseudoHeaders := []string{":method", ":authority", ":scheme", ":path"}
	if !reflect.DeepEqual(cfg.TLS.HTTP2Profile.PseudoHeaderOrder, wantPseudoHeaders) {
		t.Fatalf("PseudoHeaderOrder = %#v, want %#v", cfg.TLS.HTTP2Profile.PseudoHeaderOrder, wantPseudoHeaders)
	}
}

func TestDialViaHTTPProxySendsConnectAndKeepsTunnel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	errCh := make(chan error, 1)
	go func() {
		errCh <- serveHTTPConnectOnce(ln, "example.com:443", "user", "pass")
	}()

	host, port := listenerHostPort(t, ln)
	conn, err := dialViaHTTPProxy(upstreamProxyConfig{
		Host:     host,
		Port:     port,
		Username: "user",
		Password: "pass",
	}, "example.com:443", 2*time.Second)
	if err != nil {
		t.Fatalf("dialViaHTTPProxy returned error: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write tunnel payload: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read tunnel payload: %v", err)
	}
	if string(got) != "pong" {
		t.Fatalf("tunnel payload = %q, want pong", got)
	}

	if err := waitForServer(errCh); err != nil {
		t.Fatal(err)
	}
}

func TestDialTargetRejectsUnsupportedUpstreamProtocol(t *testing.T) {
	server := proxyServer{
		tlsConfig: tlsProfile{
			UpstreamProxy: upstreamProxyConfig{
				Protocol: "https",
				Host:     "127.0.0.1",
				Port:     10809,
			},
		},
	}

	conn, err := server.dialTarget("example.com:443")
	if err == nil {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatal("dialTarget succeeded for unsupported upstream protocol, want error")
	}
	if !strings.Contains(err.Error(), "unsupported upstream_proxy.protocol") {
		t.Fatalf("error = %q, want unsupported protocol error", err)
	}
}

func TestDialViaSocks5SendsDomainConnectWithAuth(t *testing.T) {
	cfg, errCh := startSocks5Server(t, true, func(req socks5Request) error {
		if !bytes.Equal(req.methods, []byte{0x00, 0x02}) {
			return fmt.Errorf("methods = %v, want [0 2]", req.methods)
		}
		if req.username != "user" || req.password != "pass" {
			return fmt.Errorf("auth = %q/%q, want user/pass", req.username, req.password)
		}
		if req.atyp != 0x03 {
			return fmt.Errorf("atyp = %#x, want domain", req.atyp)
		}
		if req.host != "example.com" || req.port != 443 {
			return fmt.Errorf("target = %s:%d, want example.com:443", req.host, req.port)
		}
		return nil
	})
	cfg.Username = "user"
	cfg.Password = "pass"

	conn, err := dialViaSocks5(cfg, "example.com:443", 2*time.Second)
	if err != nil {
		t.Fatalf("dialViaSocks5 returned error: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write tunnel payload: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read tunnel payload: %v", err)
	}
	if string(got) != "pong" {
		t.Fatalf("tunnel payload = %q, want pong", got)
	}

	if err := waitForServer(errCh); err != nil {
		t.Fatal(err)
	}
}

func TestDialViaSocks5EncodesIPv6Target(t *testing.T) {
	cfg, errCh := startSocks5Server(t, false, func(req socks5Request) error {
		if !bytes.Equal(req.methods, []byte{0x00}) {
			return fmt.Errorf("methods = %v, want [0]", req.methods)
		}
		if req.atyp != 0x04 {
			return fmt.Errorf("atyp = %#x, want IPv6", req.atyp)
		}
		if req.host != "2001:db8::1" || req.port != 8443 {
			return fmt.Errorf("target = [%s]:%d, want [2001:db8::1]:8443", req.host, req.port)
		}
		return nil
	})

	conn, err := dialViaSocks5(cfg, net.JoinHostPort("2001:db8::1", "8443"), 2*time.Second)
	if err != nil {
		t.Fatalf("dialViaSocks5 returned error: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write tunnel payload: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read tunnel payload: %v", err)
	}
	if string(got) != "pong" {
		t.Fatalf("tunnel payload = %q, want pong", got)
	}

	if err := waitForServer(errCh); err != nil {
		t.Fatal(err)
	}
}

type socks5Request struct {
	methods  []byte
	username string
	password string
	atyp     byte
	host     string
	port     int
}

func serveHTTPConnectOnce(ln net.Listener, target, username, password string) error {
	conn, err := ln.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	reader := bufio.NewReader(conn)
	req, err := http.ReadRequest(reader)
	if err != nil {
		return fmt.Errorf("read CONNECT request: %w", err)
	}
	if req.Method != http.MethodConnect {
		return fmt.Errorf("method = %s, want CONNECT", req.Method)
	}
	if req.Host != target {
		return fmt.Errorf("host = %q, want %q", req.Host, target)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
	if got := req.Header.Get("Proxy-Authorization"); got != wantAuth {
		return fmt.Errorf("Proxy-Authorization = %q, want %q", got, wantAuth)
	}

	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return fmt.Errorf("write CONNECT response: %w", err)
	}
	payload := make([]byte, 4)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return fmt.Errorf("read tunnel payload: %w", err)
	}
	if string(payload) != "ping" {
		return fmt.Errorf("tunnel payload = %q, want ping", payload)
	}
	if _, err := conn.Write([]byte("pong")); err != nil {
		return fmt.Errorf("write tunnel payload: %w", err)
	}
	return nil
}

func startSocks5Server(t *testing.T, requireAuth bool, validate func(socks5Request) error) (upstreamProxyConfig, <-chan error) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen SOCKS5: %v", err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
	})

	errCh := make(chan error, 1)
	go func() {
		errCh <- serveSocks5Once(ln, requireAuth, validate)
	}()

	host, port := listenerHostPort(t, ln)
	return upstreamProxyConfig{Host: host, Port: port}, errCh
}

func serveSocks5Once(ln net.Listener, requireAuth bool, validate func(socks5Request) error) error {
	conn, err := ln.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	reader := bufio.NewReader(conn)
	req := socks5Request{}

	head := make([]byte, 2)
	if _, err := io.ReadFull(reader, head); err != nil {
		return fmt.Errorf("read greeting: %w", err)
	}
	if head[0] != 0x05 {
		return fmt.Errorf("SOCKS version = %#x, want 0x05", head[0])
	}
	req.methods = make([]byte, int(head[1]))
	if _, err := io.ReadFull(reader, req.methods); err != nil {
		return fmt.Errorf("read methods: %w", err)
	}

	if requireAuth {
		if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
			return fmt.Errorf("write auth method: %w", err)
		}
		authHead := make([]byte, 2)
		if _, err := io.ReadFull(reader, authHead); err != nil {
			return fmt.Errorf("read auth header: %w", err)
		}
		if authHead[0] != 0x01 {
			return fmt.Errorf("auth version = %#x, want 0x01", authHead[0])
		}
		username := make([]byte, int(authHead[1]))
		if _, err := io.ReadFull(reader, username); err != nil {
			return fmt.Errorf("read username: %w", err)
		}
		passwordLen, err := reader.ReadByte()
		if err != nil {
			return fmt.Errorf("read password length: %w", err)
		}
		password := make([]byte, int(passwordLen))
		if _, err := io.ReadFull(reader, password); err != nil {
			return fmt.Errorf("read password: %w", err)
		}
		req.username = string(username)
		req.password = string(password)
		if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
			return fmt.Errorf("write auth response: %w", err)
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			return fmt.Errorf("write no-auth method: %w", err)
		}
	}

	connectHead := make([]byte, 4)
	if _, err := io.ReadFull(reader, connectHead); err != nil {
		return fmt.Errorf("read connect header: %w", err)
	}
	if connectHead[0] != 0x05 || connectHead[1] != 0x01 || connectHead[2] != 0x00 {
		return fmt.Errorf("connect header = %v, want version/cmd/rsv 5/1/0", connectHead[:3])
	}
	req.atyp = connectHead[3]
	host, err := readSocks5Host(reader, req.atyp)
	if err != nil {
		return err
	}
	req.host = host
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(reader, portBytes); err != nil {
		return fmt.Errorf("read target port: %w", err)
	}
	req.port = int(portBytes[0])<<8 | int(portBytes[1])

	if validate != nil {
		if err := validate(req); err != nil {
			return err
		}
	}

	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return fmt.Errorf("write connect response: %w", err)
	}
	payload := make([]byte, 4)
	if _, err := io.ReadFull(reader, payload); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return fmt.Errorf("read tunnel payload: %w", err)
	}
	if string(payload) != "ping" {
		return fmt.Errorf("tunnel payload = %q, want ping", payload)
	}
	if _, err := conn.Write([]byte("pong")); err != nil {
		return fmt.Errorf("write tunnel payload: %w", err)
	}
	return nil
}

func readSocks5Host(reader *bufio.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		ip := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(reader, ip); err != nil {
			return "", fmt.Errorf("read IPv4 target: %w", err)
		}
		return net.IP(ip).String(), nil
	case 0x03:
		length, err := reader.ReadByte()
		if err != nil {
			return "", fmt.Errorf("read domain length: %w", err)
		}
		host := make([]byte, int(length))
		if _, err := io.ReadFull(reader, host); err != nil {
			return "", fmt.Errorf("read domain target: %w", err)
		}
		return string(host), nil
	case 0x04:
		ip := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(reader, ip); err != nil {
			return "", fmt.Errorf("read IPv6 target: %w", err)
		}
		return net.IP(ip).String(), nil
	default:
		return "", fmt.Errorf("unknown atyp: %#x", atyp)
	}
}

func listenerHostPort(t *testing.T, ln net.Listener) (string, int) {
	t.Helper()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split listener addr: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse listener port: %v", err)
	}
	return host, port
}

func waitForServer(errCh <-chan error) error {
	select {
	case err := <-errCh:
		return err
	case <-time.After(3 * time.Second):
		return errors.New("server did not finish")
	}
}
