package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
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

func TestBrowserALPNProtocolsRequiresExplicitNegotiation(t *testing.T) {
	tests := []struct {
		name       string
		negotiated string
		want       []string
	}{
		{name: "h2", negotiated: "h2", want: []string{"h2"}},
		{name: "http1", negotiated: "http/1.1", want: []string{"http/1.1"}},
		{name: "empty", negotiated: "", want: []string{"http/1.1"}},
		{name: "unknown", negotiated: "spdy/3", want: []string{"http/1.1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := browserALPNProtocols(tt.negotiated); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("browserALPNProtocols(%q) = %#v, want %#v", tt.negotiated, got, tt.want)
			}
		})
	}
}

func TestHTTP2ReplayEnabledMode(t *testing.T) {
	server := proxyServer{}
	if !server.http2ReplayEnabled() {
		t.Fatal("empty mode should enable HTTP/2 replay")
	}

	server.tlsConfig.HTTP2Profile.Mode = "disabled"
	if server.http2ReplayEnabled() {
		t.Fatal("disabled mode should disable HTTP/2 replay")
	}

	server.tlsConfig.HTTP2Profile.Mode = "auto"
	if !server.http2ReplayEnabled() {
		t.Fatal("auto mode should enable HTTP/2 replay")
	}

	server.tlsConfig.HTTP2Profile.Mode = "replay"
	if !server.http2ReplayEnabled() {
		t.Fatal("replay mode should enable HTTP/2 replay")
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

func TestResolveHTTP2ProfileDefaultsToChrome119(t *testing.T) {
	profile := resolveHTTP2Profile(tlsProfile{UTLSProfile: "Chrome_119"})

	if profile.Name != "Chrome_119" {
		t.Fatalf("Name = %q, want Chrome_119", profile.Name)
	}
	wantSettings := []http2.Setting{
		{ID: http2.SettingHeaderTableSize, Val: 65536},
		{ID: http2.SettingEnablePush, Val: 0},
		{ID: http2.SettingMaxConcurrentStreams, Val: 1000},
		{ID: http2.SettingInitialWindowSize, Val: 6291456},
		{ID: http2.SettingMaxHeaderListSize, Val: 262144},
	}
	if !reflect.DeepEqual(profile.Settings, wantSettings) {
		t.Fatalf("Settings = %#v, want %#v", profile.Settings, wantSettings)
	}
	if profile.ConnectionWindowUpdate != 15663105 {
		t.Fatalf("ConnectionWindowUpdate = %d, want 15663105", profile.ConnectionWindowUpdate)
	}
	if !reflect.DeepEqual(profile.PseudoHeaderOrder, []string{":method", ":authority", ":scheme", ":path"}) {
		t.Fatalf("PseudoHeaderOrder = %#v", profile.PseudoHeaderOrder)
	}
}

func TestResolveHTTP2ProfileKeepsLegacyOverrides(t *testing.T) {
	profile := resolveHTTP2Profile(tlsProfile{
		UTLSProfile: "Chrome_119",
		HTTP2Profile: http2Fingerprint{
			SettingsFrame: map[string]uint32{
				"HEADER_TABLE_SIZE":   32768,
				"INITIAL_WINDOW_SIZE": 1048576,
			},
			PseudoHeaderOrder: []string{":method", ":path", ":authority", ":scheme"},
		},
	})

	if got := settingValue(profile.Settings, http2.SettingHeaderTableSize, 0); got != 32768 {
		t.Fatalf("HEADER_TABLE_SIZE = %d, want 32768", got)
	}
	if got := settingValue(profile.Settings, http2.SettingInitialWindowSize, 0); got != 1048576 {
		t.Fatalf("INITIAL_WINDOW_SIZE = %d, want 1048576", got)
	}
	if !reflect.DeepEqual(profile.PseudoHeaderOrder, []string{":method", ":path", ":authority", ":scheme"}) {
		t.Fatalf("PseudoHeaderOrder = %#v", profile.PseudoHeaderOrder)
	}
}

func TestHTTP2ReplayClientWritesChromeProfileFrames(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	serverErr := make(chan error, 1)
	go func() {
		serverErr <- assertHTTP2ReplayFrames(serverConn)
	}()

	client, err := newHTTP2ReplayClient(clientConn, resolveHTTP2Profile(tlsProfile{UTLSProfile: "Chrome_119"}))
	if err != nil {
		t.Fatalf("newHTTP2ReplayClient returned error: %v", err)
	}
	defer client.Close()

	req, err := http.NewRequest(http.MethodGet, "https://example.com/path?q=1", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/119.0.0.0")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	resp, err := client.RoundTrip(req)
	if err != nil {
		if serverErr := waitForServer(serverErr); serverErr != nil {
			t.Logf("server error: %v", serverErr)
		}
		t.Fatalf("RoundTrip returned error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("StatusCode = %d, want 200", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		if serverErr := waitForServer(serverErr); serverErr != nil {
			t.Logf("server error: %v", serverErr)
		}
		t.Fatalf("read body: %v", err)
	}
	if string(body) != "ok" {
		t.Fatalf("body = %q, want ok", body)
	}

	if err := waitForServer(serverErr); err != nil {
		t.Fatal(err)
	}
}

func TestServeHTTP2ReplayEndToEndWithBufferedResponse(t *testing.T) {
	originLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen origin: %v", err)
	}
	defer originLn.Close()

	const responseSize = 128 * 1024
	originErr := make(chan error, 1)
	go func() {
		originErr <- serveHTTP2OriginOnce(originLn, responseSize)
	}()

	upstreamConn, err := net.Dial("tcp", originLn.Addr().String())
	if err != nil {
		t.Fatalf("dial origin: %v", err)
	}

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy side: %v", err)
	}
	defer proxyLn.Close()

	proxyErr := make(chan error, 1)
	proxyServer := proxyServer{tlsConfig: tlsProfile{UTLSProfile: "Chrome_119"}}
	go func() {
		conn, err := proxyLn.Accept()
		if err != nil {
			proxyErr <- err
			return
		}
		proxyErr <- proxyServer.serveHTTP2Replay(conn, upstreamConn)
	}()

	transport := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			dialer := net.Dialer{}
			return dialer.DialContext(ctx, "tcp", proxyLn.Addr().String())
		},
	}
	defer transport.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodGet, "http://example.com/end-to-end?x=1", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/119.0.0.0")
	req.Header.Set("Accept", "text/html")

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip returned error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("StatusCode = %d, want 200", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if len(body) != responseSize {
		t.Fatalf("body len = %d, want %d", len(body), responseSize)
	}

	_ = resp.Body.Close()
	transport.CloseIdleConnections()
	if err := waitForServer(originErr); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-proxyErr:
		if err != nil {
			t.Fatalf("proxy returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("proxy did not finish")
	}
}

func TestServeHTTP2ReplayHandlesConcurrentRequests(t *testing.T) {
	originLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen origin: %v", err)
	}
	defer originLn.Close()

	originErr := make(chan error, 1)
	go func() {
		conn, err := originLn.Accept()
		if err != nil {
			originErr <- err
			return
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		server := &http2.Server{}
		server.ServeConn(conn, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, r.URL.Path)
		})})
		originErr <- nil
	}()

	upstreamConn, err := net.Dial("tcp", originLn.Addr().String())
	if err != nil {
		t.Fatalf("dial origin: %v", err)
	}

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy side: %v", err)
	}
	defer proxyLn.Close()

	proxyErr := make(chan error, 1)
	proxyServer := proxyServer{tlsConfig: tlsProfile{UTLSProfile: "Chrome_119"}}
	go func() {
		conn, err := proxyLn.Accept()
		if err != nil {
			proxyErr <- err
			return
		}
		proxyErr <- proxyServer.serveHTTP2Replay(conn, upstreamConn)
	}()

	transport := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			dialer := net.Dialer{}
			return dialer.DialContext(ctx, "tcp", proxyLn.Addr().String())
		},
	}
	defer transport.CloseIdleConnections()

	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for i := 0; i < 8; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			path := fmt.Sprintf("/asset-%d", i)
			req, err := http.NewRequest(http.MethodGet, "http://example.com"+path, nil)
			if err != nil {
				errCh <- err
				return
			}
			req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/119.0.0.0")
			resp, err := transport.RoundTrip(req)
			if err != nil {
				errCh <- err
				return
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				errCh <- err
				return
			}
			if string(body) != path {
				errCh <- fmt.Errorf("body = %q, want %q", string(body), path)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}

	transport.CloseIdleConnections()
	select {
	case err := <-originErr:
		if err != nil {
			t.Fatalf("origin returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("origin did not finish")
	}
	select {
	case err := <-proxyErr:
		if err != nil {
			t.Fatalf("proxy returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("proxy did not finish")
	}
}

func TestFallbackRoundTripHTTP1ReturnsOriginResponse(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
			return
		}
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if string(body) != "payload" {
			t.Errorf("body = %q, want payload", string(body))
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "fallback-ok")
	}))
	defer origin.Close()

	req, err := http.NewRequest(http.MethodPost, origin.URL+"/fallback?q=1", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/119.0.0.0")

	server := proxyServer{tlsConfig: tlsProfile{UTLSProfile: "Chrome_119"}}
	resp, err := server.fallbackRoundTripHTTP1(req, []byte("payload"))
	if err != nil {
		t.Fatalf("fallbackRoundTripHTTP1 returned error: %v", err)
	}
	defer resp.Body.Close()

	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if string(got) != "fallback-ok" {
		t.Fatalf("response body = %q, want fallback-ok", string(got))
	}
}

func TestShouldRetryHTTP2ReplayOnlyForSafeConnectionFailures(t *testing.T) {
	connectionErr := fmt.Errorf("upstream goaway: last_stream=1 code=PROTOCOL_ERROR")

	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
		req := httptest.NewRequest(method, "https://example.com/path", nil)
		if !shouldRetryHTTP2Replay(req, connectionErr) {
			t.Fatalf("%s connection failure should be retried once", method)
		}
	}

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		req := httptest.NewRequest(method, "https://example.com/path", nil)
		if shouldRetryHTTP2Replay(req, connectionErr) {
			t.Fatalf("%s connection failure must not be replayed automatically", method)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "https://example.com/path", nil)
	if shouldRetryHTTP2Replay(req, fmt.Errorf("invalid upstream HTTP/2 status")) {
		t.Fatal("non-connection replay error should not trigger reconnect retry")
	}
	if shouldRetryHTTP2Replay(nil, connectionErr) {
		t.Fatal("nil request should not trigger reconnect retry")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	canceledReq := req.WithContext(ctx)
	if shouldRetryHTTP2Replay(canceledReq, connectionErr) {
		t.Fatal("canceled request should not trigger reconnect retry")
	}
	if !isHTTPRequestCanceled(canceledReq, connectionErr) {
		t.Fatal("canceled request context should be classified as canceled")
	}
	if !isHTTPRequestCanceled(req, context.Canceled) {
		t.Fatal("context.Canceled error should be classified as canceled")
	}
}

func TestHTTP2ReplaySessionRetriesSafeRequestOnFreshConnection(t *testing.T) {
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("origin protocol = %s, want HTTP/2", r.Proto)
		}
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		if r.URL.Path != "/retry" {
			t.Errorf("path = %s, want /retry", r.URL.Path)
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "retry-ok")
	}))
	origin.EnableHTTP2 = true
	origin.StartTLS()
	defer origin.Close()

	initialClientConn, initialServerConn := net.Pipe()
	firstErr := make(chan error, 1)
	go func() {
		firstErr <- serveHTTP2GoAwayAfterRequest(initialServerConn)
	}()

	profile := resolveHTTP2Profile(tlsProfile{UTLSProfile: "Chrome_119"})
	client, err := newHTTP2ReplayClient(initialClientConn, profile)
	if err != nil {
		t.Fatalf("newHTTP2ReplayClient returned error: %v", err)
	}
	session := &http2ReplaySession{
		proxy:   &proxyServer{tlsConfig: tlsProfile{UTLSProfile: "Chrome_119"}},
		profile: profile,
		client:  client,
	}
	defer session.Close()

	req, err := http.NewRequest(http.MethodGet, origin.URL+"/retry", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, retried, err := session.RoundTripWithBody(req, nil)
	if err != nil {
		t.Fatalf("RoundTripWithBody returned error: %v", err)
	}
	defer resp.Body.Close()
	if !retried {
		t.Fatal("RoundTripWithBody retried = false, want true")
	}

	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if string(got) != "retry-ok" {
		t.Fatalf("response body = %q, want retry-ok", string(got))
	}
	if err := waitForServer(firstErr); err != nil {
		t.Fatal(err)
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

func assertHTTP2ReplayFrames(conn net.Conn) error {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(conn, preface); err != nil {
		return fmt.Errorf("read client preface: %w", err)
	}
	if string(preface) != http2.ClientPreface {
		return fmt.Errorf("client preface = %q, want HTTP/2 client preface", string(preface))
	}

	framer := http2.NewFramer(conn, conn)
	framer.ReadMetaHeaders = hpack.NewDecoder(1<<20, nil)

	settingsFrame, err := readNextFrameOfType[*http2.SettingsFrame](framer)
	if err != nil {
		return err
	}
	if settingsFrame.IsAck() {
		return fmt.Errorf("first settings frame is ACK")
	}
	wantSettings := []http2.Setting{
		{ID: http2.SettingHeaderTableSize, Val: 65536},
		{ID: http2.SettingEnablePush, Val: 0},
		{ID: http2.SettingMaxConcurrentStreams, Val: 1000},
		{ID: http2.SettingInitialWindowSize, Val: 6291456},
		{ID: http2.SettingMaxHeaderListSize, Val: 262144},
	}
	gotSettings := make([]http2.Setting, 0, settingsFrame.NumSettings())
	for i := 0; i < settingsFrame.NumSettings(); i++ {
		gotSettings = append(gotSettings, settingsFrame.Setting(i))
	}
	if !reflect.DeepEqual(gotSettings, wantSettings) {
		return fmt.Errorf("settings = %#v, want %#v", gotSettings, wantSettings)
	}

	windowUpdate, err := readNextFrameOfType[*http2.WindowUpdateFrame](framer)
	if err != nil {
		return err
	}
	if windowUpdate.StreamID != 0 || windowUpdate.Increment != 15663105 {
		return fmt.Errorf("connection WINDOW_UPDATE = stream %d increment %d, want stream 0 increment 15663105",
			windowUpdate.StreamID, windowUpdate.Increment)
	}

	headersFrame, err := readNextFrameOfType[*http2.MetaHeadersFrame](framer)
	if err != nil {
		return err
	}
	wantHeaderPrefix := []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":authority", Value: "example.com"},
		{Name: ":scheme", Value: "https"},
		{Name: ":path", Value: "/path?q=1"},
		{Name: "user-agent", Value: "Mozilla/5.0 Chrome/119.0.0.0"},
		{Name: "accept", Value: "text/html"},
	}
	if len(headersFrame.Fields) < len(wantHeaderPrefix) {
		return fmt.Errorf("headers = %#v, want at least %d fields", headersFrame.Fields, len(wantHeaderPrefix))
	}
	for i, want := range wantHeaderPrefix {
		got := headersFrame.Fields[i]
		if got.Name != want.Name || got.Value != want.Value {
			return fmt.Errorf("header[%d] = %s: %q, want %s: %q", i, got.Name, got.Value, want.Name, want.Value)
		}
	}

	var responseBlock bytes.Buffer
	encoder := hpack.NewEncoder(&responseBlock)
	if err := encoder.WriteField(hpack.HeaderField{Name: ":status", Value: "200"}); err != nil {
		return fmt.Errorf("encode status: %w", err)
	}
	if err := encoder.WriteField(hpack.HeaderField{Name: "content-type", Value: "text/plain"}); err != nil {
		return fmt.Errorf("encode content-type: %w", err)
	}
	if err := framer.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      headersFrame.StreamID,
		EndHeaders:    true,
		BlockFragment: responseBlock.Bytes(),
	}); err != nil {
		return fmt.Errorf("write response headers: %w", err)
	}
	if err := framer.WriteData(headersFrame.StreamID, true, []byte("ok")); err != nil {
		return fmt.Errorf("write response body: %w", err)
	}
	if _, err := readNextFrameOfType[*http2.WindowUpdateFrame](framer); err != nil {
		return fmt.Errorf("read connection WINDOW_UPDATE: %w", err)
	}
	return nil
}

func serveHTTP2OriginOnce(ln net.Listener, responseSize int) error {
	conn, err := ln.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(conn, preface); err != nil {
		return fmt.Errorf("read client preface: %w", err)
	}
	if string(preface) != http2.ClientPreface {
		return fmt.Errorf("client preface = %q, want HTTP/2 client preface", string(preface))
	}

	framer := http2.NewFramer(conn, conn)
	framer.ReadMetaHeaders = hpack.NewDecoder(1<<20, nil)

	settingsFrame, err := readNextFrameOfType[*http2.SettingsFrame](framer)
	if err != nil {
		return err
	}
	if settingsFrame.IsAck() {
		return fmt.Errorf("first origin settings frame is ACK")
	}

	if err := framer.WriteSettings(
		http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 1000},
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: 6291456},
	); err != nil {
		return fmt.Errorf("write server settings: %w", err)
	}

	headersFrame, err := readNextFrameOfType[*http2.MetaHeadersFrame](framer)
	if err != nil {
		return err
	}
	wantPseudo := []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":authority", Value: "example.com"},
		{Name: ":path", Value: "/end-to-end?x=1"},
	}
	for _, want := range wantPseudo {
		if got := findHeaderField(headersFrame.Fields, want.Name); got != want.Value {
			return fmt.Errorf("%s = %q, want %q", want.Name, got, want.Value)
		}
	}

	var responseBlock bytes.Buffer
	encoder := hpack.NewEncoder(&responseBlock)
	if err := encoder.WriteField(hpack.HeaderField{Name: ":status", Value: "200"}); err != nil {
		return fmt.Errorf("encode status: %w", err)
	}
	if err := encoder.WriteField(hpack.HeaderField{Name: "content-type", Value: "text/plain"}); err != nil {
		return fmt.Errorf("encode content-type: %w", err)
	}
	if err := framer.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      headersFrame.StreamID,
		EndHeaders:    true,
		BlockFragment: responseBlock.Bytes(),
	}); err != nil {
		return fmt.Errorf("write response headers: %w", err)
	}

	remaining := responseSize
	written := 0
	chunk := bytes.Repeat([]byte("x"), defaultHTTP2MaxFrameSize)
	for remaining > 0 {
		n := len(chunk)
		if remaining < n {
			n = remaining
		}
		remaining -= n
		written += n
		if err := framer.WriteData(headersFrame.StreamID, remaining == 0, chunk[:n]); err != nil {
			return fmt.Errorf("write response data: %w", err)
		}
	}
	finalFrameSize := written % defaultHTTP2MaxFrameSize
	if finalFrameSize == 0 && written > 0 {
		finalFrameSize = defaultHTTP2MaxFrameSize
	}
	expectedStreamAcknowledged := written - finalFrameSize
	acknowledged := 0
	for acknowledged < expectedStreamAcknowledged {
		frame, err := readNextFrameOfType[*http2.WindowUpdateFrame](framer)
		if err != nil {
			return fmt.Errorf("read response WINDOW_UPDATE: %w", err)
		}
		if frame.StreamID == headersFrame.StreamID {
			acknowledged += int(frame.Increment)
		}
	}
	return nil
}

func serveHTTP2GoAwayAfterRequest(conn net.Conn) error {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(conn, preface); err != nil {
		return fmt.Errorf("read client preface: %w", err)
	}
	if string(preface) != http2.ClientPreface {
		return fmt.Errorf("client preface = %q, want HTTP/2 client preface", string(preface))
	}

	framer := http2.NewFramer(conn, conn)
	framer.ReadMetaHeaders = hpack.NewDecoder(1<<20, nil)

	settingsFrame, err := readNextFrameOfType[*http2.SettingsFrame](framer)
	if err != nil {
		return err
	}
	if settingsFrame.IsAck() {
		return fmt.Errorf("first GOAWAY test settings frame is ACK")
	}

	headersFrame, err := readNextFrameOfType[*http2.MetaHeadersFrame](framer)
	if err != nil {
		return err
	}
	if got := findHeaderField(headersFrame.Fields, ":method"); got != http.MethodGet {
		return fmt.Errorf(":method = %q, want GET", got)
	}

	if err := framer.WriteGoAway(headersFrame.StreamID, http2.ErrCodeProtocol, []byte("retry")); err != nil {
		return fmt.Errorf("write GOAWAY: %w", err)
	}
	return nil
}

func findHeaderField(fields []hpack.HeaderField, name string) string {
	for _, field := range fields {
		if field.Name == name {
			return field.Value
		}
	}
	return ""
}

func readNextFrameOfType[T http2.Frame](framer *http2.Framer) (T, error) {
	var zero T
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			return zero, err
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if f.IsAck() {
				continue
			}
		}
		if typed, ok := frame.(T); ok {
			return typed, nil
		}
	}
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
