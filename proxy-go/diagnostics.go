package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const diagnosticLogMaxBytes int64 = 5 << 20

type diagnosticLogger struct {
	mu   sync.Mutex
	file *os.File
	path string
}

type diagnosticEvent struct {
	Time     string `json:"time"`
	Level    string `json:"level"`
	Category string `json:"category"`
	Event    string `json:"event"`
	Host     string `json:"host,omitempty"`
	Path     string `json:"path,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Error    string `json:"error,omitempty"`
}

var diagnostics *diagnosticLogger

func initDiagnostics(appDir string) (string, error) {
	if strings.TrimSpace(appDir) == "" {
		appDir = "."
	}
	logDir := filepath.Join(appDir, "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		return "", err
	}

	path := filepath.Join(logDir, "proxy-diagnostics.jsonl")
	rotateDiagnosticLog(path)

	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return "", err
	}
	diagnostics = &diagnosticLogger{file: file, path: path}
	writeDiagnosticEvent("info", "proxy", "diagnostics_ready", "", "", path, nil)
	return path, nil
}

func closeDiagnostics() {
	if diagnostics == nil {
		return
	}
	diagnostics.mu.Lock()
	defer diagnostics.mu.Unlock()
	if diagnostics.file != nil {
		_ = diagnostics.file.Close()
		diagnostics.file = nil
	}
}

func rotateDiagnosticLog(path string) {
	info, err := os.Stat(path)
	if err != nil || info.Size() <= diagnosticLogMaxBytes {
		return
	}
	rotated := path + ".1"
	_ = os.Remove(rotated)
	_ = os.Rename(path, rotated)
}

func writeDiagnosticEvent(level, category, event, host, requestPath, detail string, err error) {
	if diagnostics == nil || diagnostics.file == nil {
		return
	}
	item := diagnosticEvent{
		Time:     time.Now().Format(time.RFC3339Nano),
		Level:    level,
		Category: category,
		Event:    event,
		Host:     host,
		Path:     requestPath,
		Detail:   detail,
	}
	if err != nil {
		item.Error = err.Error()
	}
	line, marshalErr := json.Marshal(item)
	if marshalErr != nil {
		return
	}

	diagnostics.mu.Lock()
	defer diagnostics.mu.Unlock()
	if diagnostics.file == nil {
		return
	}
	_, _ = diagnostics.file.Write(append(line, '\n'))
}

func appDirFromConfigPath(configPath string) string {
	if strings.TrimSpace(configPath) != "" {
		if abs, err := filepath.Abs(configPath); err == nil {
			configPath = abs
		}
		configDir := filepath.Dir(configPath)
		if strings.EqualFold(filepath.Base(configDir), "configs") {
			return filepath.Dir(configDir)
		}
	}
	if exePath, err := os.Executable(); err == nil {
		return filepath.Dir(exePath)
	}
	return "."
}

func diagnosticRequestFields(req *http.Request) (string, string) {
	if req == nil {
		return "", ""
	}
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	path := ""
	if req.URL != nil {
		path = req.URL.RequestURI()
	}
	return host, path
}
