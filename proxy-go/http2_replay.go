package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const (
	defaultHTTP2MaxFrameSize      = 16384
	defaultHTTP2MaxHeaderListSize = 16 << 20
)

type resolvedHTTP2Profile struct {
	Name                   string
	Settings               []http2.Setting
	PseudoHeaderOrder      []string
	HeaderOrder            []string
	ConnectionWindowUpdate uint32
	HeaderTableSize        uint32
	MaxConcurrentStreams   uint32
}

type http2ReplayClient struct {
	conn    net.Conn
	framer  *http2.Framer
	profile resolvedHTTP2Profile

	writeMu      sync.Mutex
	nextStreamID uint32
	streams      map[uint32]*http2ReplayStream
	streamsMu    sync.Mutex

	headerBlock   bytes.Buffer
	headerEncoder *hpack.Encoder
	maxFrameSize  uint32

	closeOnce sync.Once
	closed    chan struct{}
	errMu     sync.Mutex
	err       error

	peerHeaderTableSize uint32
}

type http2ReplaySession struct {
	proxy   *proxyServer
	profile resolvedHTTP2Profile

	mu     sync.Mutex
	client *http2ReplayClient
}

type http2ReplayStream struct {
	id        uint32
	responseC chan http2ReplayResponse
	body      *bufferedHTTP2Body

	mu           sync.Mutex
	responseSent bool
	closed       bool
}

type http2ReplayResponse struct {
	resp *http.Response
	err  error
}

type bufferedHTTP2Body struct {
	mu          sync.Mutex
	cond        *sync.Cond
	buf         bytes.Buffer
	writeClosed bool
	readClosed  bool
	err         error
}

func (p *proxyServer) serveHTTP2Replay(browserConn net.Conn, upstreamConn net.Conn) error {
	profile := resolveHTTP2Profile(p.tlsConfig)
	client, err := newHTTP2ReplayClient(upstreamConn, profile)
	if err != nil {
		return err
	}
	session := &http2ReplaySession{
		proxy:   p,
		profile: profile,
		client:  client,
	}
	defer session.Close()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := readRequestBody(r)
		if err != nil {
			logHTTP2ReplayError(r, err)
			if isHTTPRequestCanceled(r, err) {
				return
			}
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}

		resp, retried, err := session.RoundTripWithBody(r, body)
		usedFallback := false
		if err != nil {
			if retried {
				logHTTP2ReplayRetryError(r, err)
			} else {
				logHTTP2ReplayError(r, err)
			}
			if isHTTPRequestCanceled(r, err) {
				return
			}
			resp, err = p.fallbackRoundTripHTTP1(r, body)
			if err != nil {
				logHTTP2FallbackError(r, err)
				if isHTTPRequestCanceled(r, err) {
					return
				}
				http.Error(w, "Bad Gateway", http.StatusBadGateway)
				return
			}
			usedFallback = true
		}
		defer resp.Body.Close()

		copyHTTPHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		written, copyErr := io.Copy(w, resp.Body)
		if copyErr != nil {
			logHTTPResponseCopyError(r, copyErr)
			return
		}
		if usedFallback {
			logHTTP2FallbackSuccess(r, resp.StatusCode, written)
		} else if retried {
			logHTTP2ReplayRetrySuccess(r, resp.StatusCode, written)
		} else {
			logHTTP2ReplaySuccess(r, resp.StatusCode, written)
		}
	})

	server := &http2.Server{
		MaxConcurrentStreams:         maxUint32(profile.MaxConcurrentStreams, 1000),
		MaxDecoderHeaderTableSize:    profile.HeaderTableSize,
		MaxEncoderHeaderTableSize:    profile.HeaderTableSize,
		MaxUploadBufferPerConnection: int32(maxUint32(profile.ConnectionWindowUpdate+65535, 1<<20)),
		MaxUploadBufferPerStream:     int32(settingValue(profile.Settings, http2.SettingInitialWindowSize, 1<<20)),
	}
	server.ServeConn(browserConn, &http2.ServeConnOpts{Handler: handler})
	return session.Err()
}

func (s *http2ReplaySession) RoundTripWithBody(req *http.Request, body []byte) (*http.Response, bool, error) {
	client := s.currentClient()
	if client == nil {
		return nil, false, io.ErrClosedPipe
	}

	resp, err := client.RoundTripWithBody(req, body)
	if err == nil || !shouldRetryHTTP2Replay(req, err) {
		return resp, false, err
	}

	logHTTP2ReplayRetry(req, err)
	retryClient, err := s.reconnect(req, client)
	if err != nil {
		return nil, false, err
	}

	resp, err = retryClient.RoundTripWithBody(req, body)
	return resp, true, err
}

func (s *http2ReplaySession) currentClient() *http2ReplayClient {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.client
}

func (s *http2ReplaySession) reconnect(req *http.Request, failedClient *http2ReplayClient) (*http2ReplayClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.client != failedClient && s.client != nil {
		return s.client, nil
	}

	targetAddr, serverName, err := requestTargetAddress(req)
	if err != nil {
		return nil, err
	}

	conn, alpnProtocols, err := s.proxy.dialWithFingerprintALPN(targetAddr, serverName, []string{"h2"})
	if err != nil {
		return nil, err
	}
	if !stringSliceContains(alpnProtocols, "h2") {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream did not negotiate h2: %v", alpnProtocols)
	}

	replacement, err := newHTTP2ReplayClient(conn, s.profile)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if s.client != nil {
		_ = s.client.Close()
	}
	s.client = replacement
	return replacement, nil
}

func (s *http2ReplaySession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client == nil {
		return nil
	}
	err := s.client.Close()
	s.client = nil
	return err
}

func (s *http2ReplaySession) Err() error {
	client := s.currentClient()
	if client == nil {
		return nil
	}
	return client.Err()
}

func logHTTP2ReplayError(req *http.Request, err error) {
	host, path := diagnosticRequestFields(req)
	if isHTTPRequestCanceled(req, err) {
		log.Printf("HTTP/2 replay request canceled: host=%s path=%s error=%v", host, path, err)
		writeDiagnosticEvent("info", "http2_replay", "request_canceled", host, path, "", err)
		return
	}
	log.Printf("HTTP/2 replay request failed: host=%s path=%s error=%v", host, path, err)
	event := "request_failure"
	if isHTTP2ReplayConnectionError(err) {
		event = "request_connection_failure"
	}
	writeDiagnosticEvent("warn", "http2_replay", event, host, path, "", err)
}

func logHTTP2FallbackError(req *http.Request, err error) {
	host, path := diagnosticRequestFields(req)
	if isHTTPRequestCanceled(req, err) {
		log.Printf("HTTP/2 fallback request canceled: host=%s path=%s error=%v", host, path, err)
		writeDiagnosticEvent("info", "fallback", "request_canceled", host, path, "", err)
		return
	}
	log.Printf("HTTP/2 fallback request failed: host=%s path=%s error=%v", host, path, err)
	writeDiagnosticEvent("error", "fallback", "request_failure", host, path, "", err)
}

func logHTTP2ReplayRetry(req *http.Request, err error) {
	host, path := diagnosticRequestFields(req)
	log.Printf("HTTP/2 replay retrying request on a fresh connection: host=%s path=%s error=%v", host, path, err)
	writeDiagnosticEvent("info", "http2_replay", "request_retry", host, path, "", err)
}

func logHTTP2ReplayRetryError(req *http.Request, err error) {
	host, path := diagnosticRequestFields(req)
	if isHTTPRequestCanceled(req, err) {
		log.Printf("HTTP/2 replay retry canceled: host=%s path=%s error=%v", host, path, err)
		writeDiagnosticEvent("info", "http2_replay", "request_retry_canceled", host, path, "", err)
		return
	}
	log.Printf("HTTP/2 replay retry failed: host=%s path=%s error=%v", host, path, err)
	writeDiagnosticEvent("warn", "http2_replay", "request_retry_failure", host, path, "", err)
}

func logHTTP2ReplaySuccess(req *http.Request, statusCode int, bytesWritten int64) {
	host, path := diagnosticRequestFields(req)
	writeDiagnosticEvent("info", "http2_replay", "request_success", host, path, responseDetail(statusCode, bytesWritten), nil)
}

func logHTTP2ReplayRetrySuccess(req *http.Request, statusCode int, bytesWritten int64) {
	host, path := diagnosticRequestFields(req)
	writeDiagnosticEvent("info", "http2_replay", "request_retry_success", host, path, responseDetail(statusCode, bytesWritten), nil)
}

func logHTTP2FallbackSuccess(req *http.Request, statusCode int, bytesWritten int64) {
	host, path := diagnosticRequestFields(req)
	writeDiagnosticEvent("info", "fallback", "request_success", host, path, responseDetail(statusCode, bytesWritten), nil)
}

func logHTTPResponseCopyError(req *http.Request, err error) {
	host, path := diagnosticRequestFields(req)
	if isHTTPRequestCanceled(req, err) {
		log.Printf("HTTP response copy canceled: host=%s path=%s error=%v", host, path, err)
		writeDiagnosticEvent("info", "target", "response_copy_canceled", host, path, "", err)
		return
	}
	log.Printf("HTTP response copy failed: host=%s path=%s error=%v", host, path, err)
	writeDiagnosticEvent("error", "target", "response_copy_failure", host, path, "", err)
}

func shouldRetryHTTP2Replay(req *http.Request, err error) bool {
	if req == nil || isHTTPRequestCanceled(req, err) || !isHTTP2ReplayConnectionError(err) {
		return false
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func isHTTPRequestCanceled(req *http.Request, err error) bool {
	if req != nil && req.Context().Err() == context.Canceled {
		return true
	}
	if errors.Is(err, context.Canceled) {
		return true
	}
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "context canceled") ||
		strings.Contains(message, "request canceled")
}

func isHTTP2ReplayConnectionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "upstream goaway") ||
		strings.Contains(message, "use of closed network connection") ||
		strings.Contains(message, "connection reset") ||
		strings.Contains(message, "broken pipe") ||
		strings.Contains(message, "forcibly closed") ||
		strings.Contains(message, "connection was aborted") ||
		strings.Contains(message, "wsarecv") ||
		strings.Contains(message, "wsasend")
}

func responseDetail(statusCode int, bytesWritten int64) string {
	return fmt.Sprintf("status=%d bytes=%d", statusCode, bytesWritten)
}

func (p *proxyServer) fallbackRoundTripHTTP1(req *http.Request, body []byte) (*http.Response, error) {
	targetAddr, serverName, err := requestTargetAddress(req)
	if err != nil {
		return nil, err
	}

	transport := &http.Transport{
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, _, err := p.dialWithFingerprintALPN(targetAddr, serverName, []string{"http/1.1"})
			return conn, err
		},
	}
	defer transport.CloseIdleConnections()

	outReq, err := cloneRequestForHTTP1Fallback(req, body)
	if err != nil {
		return nil, err
	}
	return transport.RoundTrip(outReq)
}

func newHTTP2ReplayClient(conn net.Conn, profile resolvedHTTP2Profile) (*http2ReplayClient, error) {
	client := &http2ReplayClient{
		conn:                conn,
		framer:              http2.NewFramer(conn, conn),
		profile:             profile,
		nextStreamID:        1,
		streams:             make(map[uint32]*http2ReplayStream),
		maxFrameSize:        defaultHTTP2MaxFrameSize,
		closed:              make(chan struct{}),
		peerHeaderTableSize: 4096,
	}
	client.framer.ReadMetaHeaders = hpack.NewDecoder(defaultHTTP2MaxHeaderListSize, nil)
	client.headerEncoder = hpack.NewEncoder(&client.headerBlock)
	client.headerEncoder.SetMaxDynamicTableSizeLimit(client.peerHeaderTableSize)
	client.headerEncoder.SetMaxDynamicTableSize(client.peerHeaderTableSize)

	client.writeMu.Lock()
	_, err := io.WriteString(conn, http2.ClientPreface)
	if err == nil {
		err = client.framer.WriteSettings(profile.Settings...)
	}
	if err == nil && profile.ConnectionWindowUpdate > 0 {
		err = client.framer.WriteWindowUpdate(0, profile.ConnectionWindowUpdate)
	}
	client.writeMu.Unlock()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	go client.readLoop()
	return client, nil
}

func (c *http2ReplayClient) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := readRequestBody(req)
	if err != nil {
		return nil, err
	}
	return c.RoundTripWithBody(req, body)
}

func (c *http2ReplayClient) RoundTripWithBody(req *http.Request, body []byte) (*http.Response, error) {
	stream := newHTTP2ReplayStream(c.allocateStreamID())
	c.addStream(stream)

	c.writeMu.Lock()
	headerBlock, err := c.encodeRequestHeadersLocked(req)
	if err != nil {
		c.writeMu.Unlock()
		c.removeStream(stream.id)
		return nil, err
	}
	err = c.framer.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      stream.id,
		BlockFragment: headerBlock,
		EndHeaders:    true,
		EndStream:     len(body) == 0,
	})
	if err == nil && len(body) > 0 {
		err = c.writeDataFramesLocked(stream.id, body)
	}
	c.writeMu.Unlock()
	if err != nil {
		c.removeStream(stream.id)
		stream.fail(err)
		return nil, err
	}

	select {
	case result := <-stream.responseC:
		return result.resp, result.err
	case <-req.Context().Done():
		c.removeStream(stream.id)
		stream.fail(req.Context().Err())
		return nil, req.Context().Err()
	case <-c.closed:
		err := c.Err()
		if err == nil {
			err = io.ErrClosedPipe
		}
		c.removeStream(stream.id)
		stream.fail(err)
		return nil, err
	}
}

func (c *http2ReplayClient) encodeRequestHeadersLocked(req *http.Request) ([]byte, error) {
	fields := buildRequestHeaderFields(req, c.profile)

	c.headerBlock.Reset()
	for _, field := range fields {
		if err := c.headerEncoder.WriteField(field); err != nil {
			return nil, err
		}
	}
	return append([]byte(nil), c.headerBlock.Bytes()...), nil
}

func (c *http2ReplayClient) writeDataFramesLocked(streamID uint32, body []byte) error {
	maxFrameSize := int(c.maxFrameSize)
	if maxFrameSize <= 0 {
		maxFrameSize = defaultHTTP2MaxFrameSize
	}
	for len(body) > 0 {
		n := maxFrameSize
		if len(body) < n {
			n = len(body)
		}
		chunk := body[:n]
		body = body[n:]
		if err := c.framer.WriteData(streamID, len(body) == 0, chunk); err != nil {
			return err
		}
	}
	return nil
}

func (c *http2ReplayClient) readLoop() {
	for {
		frame, err := c.framer.ReadFrame()
		if err != nil {
			c.failAll(err)
			return
		}

		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if err := c.handleSettingsFrame(f); err != nil {
				c.failAll(err)
				return
			}
		case *http2.MetaHeadersFrame:
			if err := c.handleMetaHeadersFrame(f); err != nil {
				c.failStream(f.StreamID, err)
			}
		case *http2.DataFrame:
			if err := c.handleDataFrame(f); err != nil {
				c.failStream(f.StreamID, err)
			}
		case *http2.RSTStreamFrame:
			c.failStream(f.StreamID, fmt.Errorf("upstream reset stream %d: %s", f.StreamID, f.ErrCode))
		case *http2.GoAwayFrame:
			c.failAll(fmt.Errorf("upstream goaway: last_stream=%d code=%s", f.LastStreamID, f.ErrCode))
			return
		case *http2.PingFrame:
			if !f.Flags.Has(http2.FlagPingAck) {
				c.writeMu.Lock()
				err := c.framer.WritePing(true, f.Data)
				c.writeMu.Unlock()
				if err != nil {
					c.failAll(err)
					return
				}
			}
		}
	}
}

func (c *http2ReplayClient) handleSettingsFrame(f *http2.SettingsFrame) error {
	if f.IsAck() {
		return nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := f.ForeachSetting(func(s http2.Setting) error {
		switch s.ID {
		case http2.SettingHeaderTableSize:
			c.peerHeaderTableSize = s.Val
			c.headerEncoder.SetMaxDynamicTableSizeLimit(s.Val)
			c.headerEncoder.SetMaxDynamicTableSize(s.Val)
		case http2.SettingMaxFrameSize:
			if s.Val >= defaultHTTP2MaxFrameSize {
				c.maxFrameSize = s.Val
			}
		}
		return nil
	}); err != nil {
		return err
	}

	return c.framer.WriteSettingsAck()
}

func (c *http2ReplayClient) handleMetaHeadersFrame(f *http2.MetaHeadersFrame) error {
	stream := c.getStream(f.StreamID)
	if stream == nil {
		return nil
	}

	if stream.hasResponse() {
		if f.StreamEnded() {
			stream.closeBody(nil)
			c.removeStream(f.StreamID)
		}
		return nil
	}

	statusCode, err := statusCodeFromMetaHeaders(f)
	if err != nil {
		return err
	}
	if statusCode >= 100 && statusCode < 200 {
		if f.StreamEnded() {
			return fmt.Errorf("upstream ended stream with informational status %d", statusCode)
		}
		return nil
	}

	resp, err := responseFromMetaHeaders(f, stream.body)
	if err != nil {
		return err
	}
	stream.deliverResponse(resp)
	if f.StreamEnded() {
		stream.closeBody(nil)
		c.removeStream(f.StreamID)
	}
	return nil
}

func (c *http2ReplayClient) handleDataFrame(f *http2.DataFrame) error {
	stream := c.getStream(f.StreamID)
	if stream == nil {
		return nil
	}

	data := append([]byte(nil), f.Data()...)
	if len(data) > 0 {
		if _, err := stream.body.Write(data); err != nil {
			return err
		}
		c.writeMu.Lock()
		err := c.framer.WriteWindowUpdate(0, uint32(len(data)))
		if err == nil && !f.StreamEnded() {
			err = c.framer.WriteWindowUpdate(f.StreamID, uint32(len(data)))
		}
		c.writeMu.Unlock()
		if err != nil {
			return err
		}
	}
	if f.StreamEnded() {
		stream.closeBody(nil)
		c.removeStream(f.StreamID)
	}
	return nil
}

func (c *http2ReplayClient) allocateStreamID() uint32 {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	id := c.nextStreamID
	c.nextStreamID += 2
	return id
}

func (c *http2ReplayClient) addStream(stream *http2ReplayStream) {
	c.streamsMu.Lock()
	c.streams[stream.id] = stream
	c.streamsMu.Unlock()
}

func (c *http2ReplayClient) getStream(id uint32) *http2ReplayStream {
	c.streamsMu.Lock()
	defer c.streamsMu.Unlock()
	return c.streams[id]
}

func (c *http2ReplayClient) removeStream(id uint32) {
	c.streamsMu.Lock()
	delete(c.streams, id)
	c.streamsMu.Unlock()
}

func (c *http2ReplayClient) failStream(id uint32, err error) {
	stream := c.getStream(id)
	if stream == nil {
		return
	}
	stream.fail(err)
	c.removeStream(id)
}

func (c *http2ReplayClient) failAll(err error) {
	if err == nil {
		err = io.ErrClosedPipe
	}
	c.closeOnce.Do(func() {
		c.streamsMu.Lock()
		streams := make([]*http2ReplayStream, 0, len(c.streams))
		for _, stream := range c.streams {
			streams = append(streams, stream)
		}
		c.streams = make(map[uint32]*http2ReplayStream)
		c.streamsMu.Unlock()

		if len(streams) == 0 && isBenignHTTP2CloseError(err) {
			err = nil
		}
		c.errMu.Lock()
		c.err = err
		c.errMu.Unlock()
		close(c.closed)
		_ = c.conn.Close()

		for _, stream := range streams {
			stream.fail(err)
		}
	})
}

func (c *http2ReplayClient) Close() error {
	c.failAll(io.ErrClosedPipe)
	return c.conn.Close()
}

func (c *http2ReplayClient) Err() error {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	if isBenignHTTP2CloseError(c.err) {
		return nil
	}
	return c.err
}

func isBenignHTTP2CloseError(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, io.ErrClosedPipe) || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "forcibly closed") ||
		strings.Contains(message, "use of closed network connection") ||
		strings.Contains(message, "connection reset by peer")
}

func newHTTP2ReplayStream(id uint32) *http2ReplayStream {
	return &http2ReplayStream{
		id:        id,
		responseC: make(chan http2ReplayResponse, 1),
		body:      newBufferedHTTP2Body(),
	}
}

func (s *http2ReplayStream) deliverResponse(resp *http.Response) {
	s.mu.Lock()
	if s.responseSent {
		s.mu.Unlock()
		return
	}
	s.responseSent = true
	s.mu.Unlock()
	s.responseC <- http2ReplayResponse{resp: resp}
}

func (s *http2ReplayStream) fail(err error) {
	s.mu.Lock()
	responseSent := s.responseSent
	closed := s.closed
	if !s.responseSent {
		s.responseSent = true
	}
	s.closed = true
	s.mu.Unlock()

	if responseSent {
		if !closed {
			s.body.CloseWrite(err)
		}
		return
	}
	s.responseC <- http2ReplayResponse{err: err}
}

func (s *http2ReplayStream) closeBody(err error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()

	s.body.CloseWrite(err)
}

func (s *http2ReplayStream) hasResponse() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.responseSent
}

func newBufferedHTTP2Body() *bufferedHTTP2Body {
	body := &bufferedHTTP2Body{}
	body.cond = sync.NewCond(&body.mu)
	return body
}

func (b *bufferedHTTP2Body) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.readClosed || b.writeClosed {
		return 0, io.ErrClosedPipe
	}
	n, err := b.buf.Write(p)
	b.cond.Broadcast()
	return n, err
}

func (b *bufferedHTTP2Body) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for b.buf.Len() == 0 && !b.writeClosed && !b.readClosed {
		b.cond.Wait()
	}
	if b.buf.Len() > 0 {
		return b.buf.Read(p)
	}
	if b.err != nil {
		return 0, b.err
	}
	return 0, io.EOF
}

func (b *bufferedHTTP2Body) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.readClosed = true
	b.writeClosed = true
	b.cond.Broadcast()
	return nil
}

func (b *bufferedHTTP2Body) CloseWrite(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.writeClosed {
		return
	}
	b.writeClosed = true
	b.err = err
	b.cond.Broadcast()
}

func resolveHTTP2Profile(tlsCfg tlsProfile) resolvedHTTP2Profile {
	fp := tlsCfg.HTTP2Profile
	profileName := strings.TrimSpace(fp.Profile)
	if profileName == "" {
		profileName = strings.TrimSpace(tlsCfg.UTLSProfile)
	}
	template := chromeHTTP2Template(profileName)

	settingsMap := map[string]uint32{}
	for _, setting := range template.Settings {
		settingsMap[settingName(setting.ID)] = setting.Val
	}
	for key, value := range fp.SettingsFrame {
		settingsMap[normalizeSettingName(key)] = value
	}
	for key, value := range fp.Settings {
		settingsMap[normalizeSettingName(key)] = value
	}

	order := normalizeSettingOrder(fp.SettingsOrder)
	if len(order) == 0 {
		for _, setting := range template.Settings {
			order = append(order, settingName(setting.ID))
		}
	}
	settings := orderedSettings(order, settingsMap)

	if len(fp.PseudoHeaderOrder) > 0 {
		template.PseudoHeaderOrder = normalizeHeaderOrder(fp.PseudoHeaderOrder)
	}
	if len(fp.HeaderOrder) > 0 {
		template.HeaderOrder = normalizeHeaderOrder(fp.HeaderOrder)
	}
	if fp.ConnectionWindowUpdate > 0 {
		template.ConnectionWindowUpdate = fp.ConnectionWindowUpdate
	}

	template.Settings = settings
	template.HeaderTableSize = settingValue(settings, http2.SettingHeaderTableSize, template.HeaderTableSize)
	template.MaxConcurrentStreams = settingValue(settings, http2.SettingMaxConcurrentStreams, template.MaxConcurrentStreams)
	return template
}

func chromeHTTP2Template(profile string) resolvedHTTP2Profile {
	name := normalizeHTTP2ProfileName(profile)
	if name == "" {
		name = "Chrome_119"
	}
	return resolvedHTTP2Profile{
		Name: name,
		Settings: []http2.Setting{
			{ID: http2.SettingHeaderTableSize, Val: 65536},
			{ID: http2.SettingEnablePush, Val: 0},
			{ID: http2.SettingMaxConcurrentStreams, Val: 1000},
			{ID: http2.SettingInitialWindowSize, Val: 6291456},
			{ID: http2.SettingMaxHeaderListSize, Val: 262144},
		},
		PseudoHeaderOrder: []string{":method", ":authority", ":scheme", ":path"},
		HeaderOrder: []string{
			"sec-ch-ua",
			"sec-ch-ua-mobile",
			"sec-ch-ua-platform",
			"upgrade-insecure-requests",
			"user-agent",
			"accept",
			"sec-fetch-site",
			"sec-fetch-mode",
			"sec-fetch-user",
			"sec-fetch-dest",
			"accept-encoding",
			"accept-language",
		},
		ConnectionWindowUpdate: 15663105,
		HeaderTableSize:        65536,
		MaxConcurrentStreams:   1000,
	}
}

func buildRequestHeaderFields(req *http.Request, profile resolvedHTTP2Profile) []hpack.HeaderField {
	pseudoValues := map[string]string{
		":method":    req.Method,
		":authority": requestAuthority(req),
		":scheme":    requestScheme(req),
		":path":      requestPath(req),
	}

	fields := make([]hpack.HeaderField, 0, len(req.Header)+4)
	for _, name := range profile.PseudoHeaderOrder {
		if value := pseudoValues[name]; value != "" {
			fields = append(fields, hpack.HeaderField{Name: name, Value: value})
		}
	}

	headerMap := normalizedRequestHeaders(req)
	used := map[string]bool{}
	for _, name := range profile.HeaderOrder {
		values, ok := headerMap[name]
		if !ok {
			continue
		}
		for _, value := range values {
			fields = append(fields, hpack.HeaderField{Name: name, Value: value, Sensitive: isSensitiveHeader(name)})
		}
		used[name] = true
	}

	remaining := make([]string, 0, len(headerMap))
	for name := range headerMap {
		if !used[name] {
			remaining = append(remaining, name)
		}
	}
	sort.Strings(remaining)
	for _, name := range remaining {
		for _, value := range headerMap[name] {
			fields = append(fields, hpack.HeaderField{Name: name, Value: value, Sensitive: isSensitiveHeader(name)})
		}
	}
	return fields
}

func normalizedRequestHeaders(req *http.Request) map[string][]string {
	headers := make(map[string][]string)
	for name, values := range req.Header {
		lower := strings.ToLower(name)
		if shouldSkipRequestHeader(lower) {
			continue
		}
		headers[lower] = append(headers[lower], values...)
	}
	if req.ContentLength >= 0 && req.ContentLength != 0 {
		if _, ok := headers["content-length"]; !ok {
			headers["content-length"] = []string{strconv.FormatInt(req.ContentLength, 10)}
		}
	}
	return headers
}

func responseFromMetaHeaders(f *http2.MetaHeadersFrame, body io.ReadCloser) (*http.Response, error) {
	statusCode, err := statusCodeFromMetaHeaders(f)
	if err != nil {
		return nil, err
	}

	headers := make(http.Header)
	for _, field := range f.RegularFields() {
		name := strings.ToLower(field.Name)
		if shouldSkipResponseHeader(name) {
			continue
		}
		headers.Add(http.CanonicalHeaderKey(name), field.Value)
	}

	return &http.Response{
		StatusCode: statusCode,
		Status:     fmt.Sprintf("%d %s", statusCode, http.StatusText(statusCode)),
		Header:     headers,
		Body:       body,
	}, nil
}

func statusCodeFromMetaHeaders(f *http2.MetaHeadersFrame) (int, error) {
	statusValue := f.PseudoValue("status")
	statusCode, err := strconv.Atoi(statusValue)
	if err != nil || statusCode < 100 || statusCode > 999 {
		return 0, fmt.Errorf("invalid upstream HTTP/2 status: %q", statusValue)
	}
	return statusCode, nil
}

func readRequestBody(req *http.Request) ([]byte, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, nil
	}
	defer req.Body.Close()
	return io.ReadAll(req.Body)
}

func copyHTTPHeaders(dst, src http.Header) {
	for name, values := range src {
		if shouldSkipResponseHeader(strings.ToLower(name)) {
			continue
		}
		for _, value := range values {
			dst.Add(name, value)
		}
	}
}

func cloneRequestForHTTP1Fallback(req *http.Request, body []byte) (*http.Request, error) {
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("missing request URL")
	}
	urlCopy := *req.URL
	urlCopy.Scheme = "https"
	urlCopy.Host = requestAuthority(req)
	if urlCopy.Host == "" {
		return nil, fmt.Errorf("missing request authority")
	}
	if urlCopy.Path == "" {
		urlCopy.Path = "/"
	}

	var bodyReader io.ReadCloser = http.NoBody
	contentLength := int64(0)
	if len(body) > 0 {
		bodyReader = io.NopCloser(bytes.NewReader(body))
		contentLength = int64(len(body))
	}

	outReq := &http.Request{
		Method:        req.Method,
		URL:           &urlCopy,
		Header:        cloneRequestHeadersForHTTP1(req.Header),
		Body:          bodyReader,
		ContentLength: contentLength,
		Host:          req.Host,
	}
	if outReq.Host == "" {
		outReq.Host = urlCopy.Host
	}
	return outReq.WithContext(req.Context()), nil
}

func cloneRequestHeadersForHTTP1(src http.Header) http.Header {
	dst := make(http.Header)
	for name, values := range src {
		lower := strings.ToLower(name)
		if shouldSkipRequestHeader(lower) {
			continue
		}
		for _, value := range values {
			dst.Add(name, value)
		}
	}
	return dst
}

func requestTargetAddress(req *http.Request) (string, string, error) {
	authority := requestAuthority(req)
	if authority == "" {
		return "", "", fmt.Errorf("missing request authority")
	}
	host := authority
	if h, _, err := net.SplitHostPort(authority); err == nil {
		host = h
	} else if strings.HasPrefix(authority, "[") && strings.Contains(authority, "]") {
		host = strings.TrimPrefix(strings.Split(authority, "]")[0], "[")
	}

	targetAddr := authority
	if _, _, err := net.SplitHostPort(targetAddr); err != nil {
		targetAddr = net.JoinHostPort(host, "443")
	}
	return targetAddr, host, nil
}

func requestAuthority(req *http.Request) string {
	if req.Host != "" {
		return req.Host
	}
	return req.URL.Host
}

func requestScheme(req *http.Request) string {
	if req.URL != nil && req.URL.Scheme != "" {
		return req.URL.Scheme
	}
	return "https"
}

func requestPath(req *http.Request) string {
	if req.URL == nil {
		return "/"
	}
	path := req.URL.RequestURI()
	if path == "" {
		path = "/"
	}
	return path
}

func shouldSkipRequestHeader(name string) bool {
	switch name {
	case "connection", "proxy-connection", "keep-alive", "upgrade", "transfer-encoding":
		return true
	default:
		return false
	}
}

func shouldSkipResponseHeader(name string) bool {
	switch name {
	case "connection", "proxy-connection", "keep-alive", "upgrade", "transfer-encoding":
		return true
	default:
		return false
	}
}

func isSensitiveHeader(name string) bool {
	switch name {
	case "authorization", "proxy-authorization":
		return true
	default:
		return false
	}
}

func settingValue(settings []http2.Setting, id http2.SettingID, fallback uint32) uint32 {
	for _, setting := range settings {
		if setting.ID == id {
			return setting.Val
		}
	}
	return fallback
}

func orderedSettings(order []string, values map[string]uint32) []http2.Setting {
	settings := make([]http2.Setting, 0, len(values))
	seen := make(map[string]bool)
	for _, name := range order {
		normalized := normalizeSettingName(name)
		id, ok := settingID(normalized)
		if !ok {
			continue
		}
		value, ok := values[normalized]
		if !ok {
			continue
		}
		settings = append(settings, http2.Setting{ID: id, Val: value})
		seen[normalized] = true
	}

	remaining := make([]string, 0, len(values))
	for name := range values {
		if !seen[name] {
			remaining = append(remaining, name)
		}
	}
	sort.Strings(remaining)
	for _, name := range remaining {
		id, ok := settingID(name)
		if !ok {
			continue
		}
		settings = append(settings, http2.Setting{ID: id, Val: values[name]})
	}
	return settings
}

func normalizeSettingOrder(order []string) []string {
	result := make([]string, 0, len(order))
	for _, name := range order {
		if normalized := normalizeSettingName(name); normalized != "" {
			result = append(result, normalized)
		}
	}
	return result
}

func normalizeHeaderOrder(order []string) []string {
	result := make([]string, 0, len(order))
	for _, name := range order {
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "" {
			result = append(result, name)
		}
	}
	return result
}

func normalizeHTTP2ProfileName(profile string) string {
	normalized := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(profile), "-", "_"))
	switch normalized {
	case "chrome_118":
		return "Chrome_118"
	case "chrome_119", "":
		return "Chrome_119"
	case "chrome_120":
		return "Chrome_120"
	case "chrome_131":
		return "Chrome_131"
	case "chrome_133":
		return "Chrome_133"
	default:
		if strings.Contains(normalized, "chrome") {
			return "Chrome_119"
		}
		return "Chrome_119"
	}
}

func normalizeSettingName(name string) string {
	name = strings.ToUpper(strings.TrimSpace(name))
	name = strings.ReplaceAll(name, "-", "_")
	name = strings.ReplaceAll(name, " ", "_")
	return name
}

func settingName(id http2.SettingID) string {
	switch id {
	case http2.SettingHeaderTableSize:
		return "HEADER_TABLE_SIZE"
	case http2.SettingEnablePush:
		return "ENABLE_PUSH"
	case http2.SettingMaxConcurrentStreams:
		return "MAX_CONCURRENT_STREAMS"
	case http2.SettingInitialWindowSize:
		return "INITIAL_WINDOW_SIZE"
	case http2.SettingMaxFrameSize:
		return "MAX_FRAME_SIZE"
	case http2.SettingMaxHeaderListSize:
		return "MAX_HEADER_LIST_SIZE"
	case http2.SettingEnableConnectProtocol:
		return "ENABLE_CONNECT_PROTOCOL"
	default:
		return ""
	}
}

func settingID(name string) (http2.SettingID, bool) {
	switch normalizeSettingName(name) {
	case "HEADER_TABLE_SIZE":
		return http2.SettingHeaderTableSize, true
	case "ENABLE_PUSH":
		return http2.SettingEnablePush, true
	case "MAX_CONCURRENT_STREAMS":
		return http2.SettingMaxConcurrentStreams, true
	case "INITIAL_WINDOW_SIZE":
		return http2.SettingInitialWindowSize, true
	case "MAX_FRAME_SIZE":
		return http2.SettingMaxFrameSize, true
	case "MAX_HEADER_LIST_SIZE":
		return http2.SettingMaxHeaderListSize, true
	case "ENABLE_CONNECT_PROTOCOL":
		return http2.SettingEnableConnectProtocol, true
	default:
		return 0, false
	}
}

func maxUint32(value, fallback uint32) uint32 {
	if value == 0 {
		return fallback
	}
	return value
}
