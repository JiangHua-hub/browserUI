package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateDynamicRootCAPersistsExpectedIdentity(t *testing.T) {
	resetRootCAForTest(t)

	ca, err := GenerateDynamicRootCA()
	if err != nil {
		t.Fatalf("GenerateDynamicRootCA returned error: %v", err)
	}

	if filepath.Base(ca.CertPath) != "AntidetectProxyCA.pem" {
		t.Fatalf("CertPath = %q, want AntidetectProxyCA.pem", ca.CertPath)
	}
	if filepath.Base(ca.KeyPath) != "AntidetectProxyCA.key" {
		t.Fatalf("KeyPath = %q, want AntidetectProxyCA.key", ca.KeyPath)
	}
	if filepath.Base(filepath.Dir(ca.CertPath)) != "certs" {
		t.Fatalf("cert directory = %q, want certs", filepath.Dir(ca.CertPath))
	}
	if ca.Cert.Subject.CommonName != "AntidetectProxyCA" {
		t.Fatalf("CommonName = %q, want AntidetectProxyCA", ca.Cert.Subject.CommonName)
	}
	if len(ca.Cert.Subject.Organization) != 1 || ca.Cert.Subject.Organization[0] != "Antidetect Proxy System" {
		t.Fatalf("Organization = %#v, want Antidetect Proxy System", ca.Cert.Subject.Organization)
	}
	if _, err := os.Stat(ca.CertPath); err != nil {
		t.Fatalf("stat cert file: %v", err)
	}
	if _, err := os.Stat(ca.KeyPath); err != nil {
		t.Fatalf("stat key file: %v", err)
	}

	rootCAMu.Lock()
	rootCA = nil
	rootCAMu.Unlock()

	loaded, err := GenerateDynamicRootCA()
	if err != nil {
		t.Fatalf("GenerateDynamicRootCA reload returned error: %v", err)
	}
	if !bytes.Equal(loaded.CertDER, ca.CertDER) {
		t.Fatal("reloaded Root CA differs from persisted certificate")
	}
}

func resetRootCAForTest(t *testing.T) {
	t.Helper()

	certPath, keyPath := rootCAPaths()

	rootCAMu.Lock()
	oldRootCA := rootCA
	rootCA = nil
	rootCAMu.Unlock()

	_ = os.Remove(certPath)
	_ = os.Remove(keyPath)

	t.Cleanup(func() {
		rootCAMu.Lock()
		rootCA = oldRootCA
		rootCAMu.Unlock()
		_ = os.Remove(certPath)
		_ = os.Remove(keyPath)
	})
}
