package generator

import (
	"debug/buildinfo"
	"os"
	"path/filepath"
	"testing"

	"github.com/mvanhorn/cli-printing-press/v4/internal/naming"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGeneratedSecureTLS proves the emitted CLI negotiates TLS 1.3 with a
// hybrid post-quantum key exchange, refuses plaintext webhook and feedback
// URLs (loopback excepted), and builds without a GODEBUG that turns ML-KEM off.
func TestGeneratedSecureTLS(t *testing.T) {
	t.Setenv("PRINTING_PRESS_VERIFY", "0")
	t.Setenv("PRINTING_PRESS_VERIFY_LIVE_HTTP", "0")
	t.Setenv("PRINTING_PRESS_DOGFOOD", "0")

	apiSpec := minimalSpec("pqtls")
	outputDir := filepath.Join(t.TempDir(), naming.CLI(apiSpec.Name))
	require.NoError(t, New(apiSpec, outputDir).Generate())

	goreleaser, err := os.ReadFile(filepath.Join(outputDir, ".goreleaser.yaml"))
	require.NoError(t, err)
	assert.Contains(t, string(goreleaser), "signs:\n  - cmd: cosign\n    artifacts: checksum")
	assert.Contains(t, string(goreleaser), `"--bundle=${signature}"`)

	requireGeneratedCompiles(t, outputDir)

	require.NoError(t, os.WriteFile(
		filepath.Join(outputDir, "internal", "client", "secure_tls_test.go"),
		[]byte(secureTLSClientTestSource()),
		0o644,
	))
	require.NoError(t, os.WriteFile(
		filepath.Join(outputDir, "internal", "cli", "secure_url_test.go"),
		[]byte(secureURLCLITestSource()),
		0o644,
	))
	require.NoError(t, os.WriteFile(
		filepath.Join(outputDir, "internal", "cliutil", "secure_url_test.go"),
		[]byte(secureURLCliutilTestSource()),
		0o644,
	))
	runGoCommand(t, outputDir, "test", "./internal/client", "-run", "TestSecureTLS", "-count=1")
	runGoCommand(t, outputDir, "test", "./internal/cli", "-run", "TestSecureURL", "-count=1")
	runGoCommand(t, outputDir, "test", "./internal/cliutil", "-run", "TestSecureURL", "-count=1")

	binaryPath := filepath.Join(outputDir, naming.CLI(apiSpec.Name))
	runGoCommand(t, outputDir, "build", "-o", binaryPath, "./cmd/"+naming.CLI(apiSpec.Name))
	info, err := buildinfo.ReadFile(binaryPath)
	require.NoError(t, err)
	for _, setting := range info.Settings {
		if setting.Key == "DefaultGODEBUG" {
			assert.NotContains(t, setting.Value, "tlsmlkem=0")
			assert.NotContains(t, setting.Value, "tlssecpmlkem=0")
		}
	}
}

func secureTLSClientTestSource() string {
	return `package client

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSecureTLSNegotiatesHybridPQ(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	c, err := newHTTPClient(5*time.Second, plainNilJar(), tlsSettings{})
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", c.Transport)
	}
	cfg := tr.TLSClientConfig
	if cfg == nil || cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion not TLS 1.3: %+v", cfg)
	}
	if len(cfg.CurvePreferences) == 0 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("CurvePreferences = %v, want X25519MLKEM768 first", cfg.CurvePreferences)
	}

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	cfg.RootCAs = pool
	resp, err := c.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.TLS == nil {
		t.Fatal("no TLS connection state")
	}
	if resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("negotiated version %x, want TLS 1.3", resp.TLS.Version)
	}
	if resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("negotiated key exchange %v, want X25519MLKEM768", resp.TLS.CurveID)
	}
}

func TestSecureTLSRefusesTLS12Server(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	c, err := newHTTPClient(5*time.Second, plainNilJar(), tlsSettings{})
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	if resp, err := c.Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Fatal("TLS 1.2-only server accepted; want handshake failure")
	}
}
`
}

func secureURLCLITestSource() string {
	return `package cli

import "testing"

func TestSecureURLWebhookSink(t *testing.T) {
	for _, target := range []string{"https://hooks.example.com/x", "http://127.0.0.1:8080/x", "http://localhost/x", "http://[::1]/x"} {
		if _, err := ParseDeliverSink("webhook:" + target); err != nil {
			t.Errorf("ParseDeliverSink(%q) = %v, want accepted", target, err)
		}
	}
	for _, target := range []string{"http://hooks.example.com/x", "ftp://hooks.example.com/x", "hooks.example.com"} {
		if _, err := ParseDeliverSink("webhook:" + target); err == nil {
			t.Errorf("ParseDeliverSink(%q) accepted, want refusal", target)
		}
	}
}

func TestSecureURLFeedbackRefusesPlaintext(t *testing.T) {
	if err := postFeedback("http://feedback.example.com/x", FeedbackEntry{Text: "x"}); err == nil {
		t.Fatal("postFeedback accepted plaintext endpoint")
	}
}
`
}

func secureURLCliutilTestSource() string {
	return `package cliutil

import (
	"crypto/tls"
	"testing"
)

func TestSecureURLCheck(t *testing.T) {
	ok := []string{"https://api.example.com", "HTTPS://api.example.com/v1", "http://127.0.0.1:9", "http://localhost:3000", "http://[::1]:80"}
	for _, raw := range ok {
		if err := CheckSecureURL(raw); err != nil {
			t.Errorf("CheckSecureURL(%q) = %v, want nil", raw, err)
		}
	}
	bad := []string{"http://api.example.com", "http://127.0.0.1.evil.example", "ws://localhost", "", "https://", "file:///etc/passwd"}
	for _, raw := range bad {
		if err := CheckSecureURL(raw); err == nil {
			t.Errorf("CheckSecureURL(%q) = nil, want error", raw)
		}
	}
}

func TestSecureURLTransportDefaults(t *testing.T) {
	tr := NewSecureTransport()
	if tr.Proxy == nil {
		t.Error("NewSecureTransport dropped ProxyFromEnvironment")
	}
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion = %x, want TLS 1.3", tr.TLSClientConfig.MinVersion)
	}
	secureCurvePreferences[0] = tls.CurveP256
	defer func() { secureCurvePreferences[0] = tls.X25519MLKEM768 }()
	if tr.TLSClientConfig.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Error("transport curve list aliases the package slice")
	}
}
`
}
