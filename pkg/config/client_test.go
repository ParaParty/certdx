package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"

	"pkg.para.party/certdx/pkg/domain"
)

// selfSignedCA returns a PEM CA certificate and its PEM private key.
func selfSignedCA(t *testing.T) (cert, key []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func TestClientConfigValidateUnsupportedMode(t *testing.T) {
	c := &ClientConfig{}
	c.SetDefault()
	c.Common.Mode = "websocket"
	c.Certificates = []ClientCertificate{
		{Name: "x", Domains: []string{"example.com"}, Actions: []UpdateActionConfig{&FileAction{SavePath: "/tmp"}}},
	}
	err := c.Validate(nil)
	if err == nil {
		t.Fatal("expected error on unsupported mode")
	}
	if !strings.Contains(err.Error(), "unsupported mode") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestClientConfigValidateInvalidReconnectInterval(t *testing.T) {
	c := &ClientConfig{}
	c.SetDefault()
	c.Common.ReconnectInterval = "not-a-duration"
	c.Certificates = []ClientCertificate{
		{Name: "x", Domains: []string{"example.com"}, Actions: []UpdateActionConfig{&FileAction{SavePath: "/tmp"}}},
	}
	c.Http.MainServer.Url = "https://example.com"
	err := c.Validate(nil)
	if err == nil {
		t.Fatal("expected error on invalid ReconnectInterval")
	}
	if !strings.Contains(err.Error(), "ReconnectInterval") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestClientConfigValidateEmptyCertificatesDefault(t *testing.T) {
	c := &ClientConfig{}
	c.SetDefault()
	c.Http.MainServer.Url = "https://example.com"
	err := c.Validate(nil)
	if err == nil {
		t.Fatal("expected error on empty certificates list")
	}
	if !strings.Contains(err.Error(), "no certificate configured") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestClientConfigValidateEmptyCertificatesAccepted(t *testing.T) {
	c := &ClientConfig{}
	c.SetDefault()
	c.Http.MainServer.Url = "https://example.com"
	err := c.Validate([]ValidatingOption{WithAcceptEmptyCertificatesList(true)})
	if err != nil {
		t.Fatalf("expected empty certificates to be accepted with option: %v", err)
	}
}

func TestClientCertificateValidateCanonicalizesDomains(t *testing.T) {
	c := &ClientCertificate{Name: "x", Domains: []string{"WWW.Example.COM.", "example.com", "www.example.com"}}
	if err := c.Validate(&validatingConfiguration{acceptEmptyUpdateActions: true}); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if want := []string{"example.com", "www.example.com"}; !slices.Equal(c.Domains, want) {
		t.Fatalf("domains: got %q want %q", c.Domains, want)
	}
}

func TestClientCertificateValidateRejectsNoDomains(t *testing.T) {
	for _, domains := range [][]string{nil, {"", "."}} {
		c := &ClientCertificate{Name: "x", Domains: domains}
		if err := c.Validate(&validatingConfiguration{acceptEmptyUpdateActions: true}); err == nil {
			t.Fatalf("domains %q: expected error", domains)
		}
	}
}

func TestClientConfigValidateHttpModeValid(t *testing.T) {
	c := &ClientConfig{}
	c.SetDefault()
	c.Common.Mode = CLIENT_MODE_HTTP
	c.Http.MainServer.Url = "https://example.com"
	c.Certificates = []ClientCertificate{
		{Name: "x", Domains: []string{"example.com"}, Actions: []UpdateActionConfig{&FileAction{SavePath: "/tmp"}}},
	}
	err := c.Validate(nil)
	if err != nil {
		t.Fatalf("expected valid http config: %v", err)
	}
}

func TestClientConfigValidateHttpModeMissingUrl(t *testing.T) {
	c := &ClientConfig{}
	c.SetDefault()
	c.Common.Mode = CLIENT_MODE_HTTP
	c.Http.MainServer.Url = ""
	c.Certificates = []ClientCertificate{
		{Name: "x", Domains: []string{"example.com"}, Actions: []UpdateActionConfig{&FileAction{SavePath: "/tmp"}}},
	}
	err := c.Validate(nil)
	if err == nil {
		t.Fatal("expected error on empty http main server url")
	}
	if !strings.Contains(err.Error(), "http main server url is empty") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestClientConfigValidateGrpcModeValid(t *testing.T) {
	dir := t.TempDir()
	bundle := filepath.Join(dir, "client.pem")
	if err := os.WriteFile(bundle, []byte("dummy"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	c := &ClientConfig{}
	c.SetDefault()
	c.Common.Mode = CLIENT_MODE_GRPC
	c.GRPC.MainServer.Server = "localhost:10002"
	c.GRPC.MainServer.PEM = bundle
	c.Certificates = []ClientCertificate{
		{Name: "x", Domains: []string{"example.com"}, Actions: []UpdateActionConfig{&FileAction{SavePath: "/tmp"}}},
	}
	err := c.Validate(nil)
	if err != nil {
		t.Fatalf("expected valid grpc config: %v", err)
	}
}

func TestClientConfigValidateGrpcModeMissingServer(t *testing.T) {
	c := &ClientConfig{}
	c.SetDefault()
	c.Common.Mode = CLIENT_MODE_GRPC
	c.GRPC.MainServer.Server = ""
	c.Certificates = []ClientCertificate{
		{Name: "x", Domains: []string{"example.com"}, Actions: []UpdateActionConfig{&FileAction{SavePath: "/tmp"}}},
	}
	err := c.Validate(nil)
	if err == nil {
		t.Fatal("expected error on empty grpc main server")
	}
	if !strings.Contains(err.Error(), "grpc main server url is empty") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestClientConfigValidateGrpcModeMissingMtlsFiles(t *testing.T) {
	c := &ClientConfig{}
	c.SetDefault()
	c.Common.Mode = CLIENT_MODE_GRPC
	c.GRPC.MainServer.Server = "localhost:10002"
	c.GRPC.MainServer.PEM = "/nonexistent/client.pem"
	c.Certificates = []ClientCertificate{
		{Name: "x", Domains: []string{"example.com"}, Actions: []UpdateActionConfig{&FileAction{SavePath: "/tmp"}}},
	}
	err := c.Validate(nil)
	if err == nil {
		t.Fatal("expected error on missing mtls files")
	}
	if !strings.Contains(err.Error(), "file not found") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestClientConfigValidateHttpMtlsMissingFiles(t *testing.T) {
	c := &ClientConfig{}
	c.SetDefault()
	c.Common.Mode = CLIENT_MODE_HTTP
	c.Http.MainServer.Url = "https://example.com"
	c.Http.MainServer.AuthMethod = HTTP_AUTH_MTLS
	c.Http.MainServer.PEM = "/nonexistent/client.pem"
	c.Certificates = []ClientCertificate{
		{Name: "x", Domains: []string{"example.com"}, Actions: []UpdateActionConfig{&FileAction{SavePath: "/tmp"}}},
	}
	err := c.Validate(nil)
	if err == nil {
		t.Fatal("expected error on missing mtls files for http")
	}
	if !strings.Contains(err.Error(), "file not found") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestClientConfigValidateHttpTokenNoMtlsCheck(t *testing.T) {
	c := &ClientConfig{}
	c.SetDefault()
	c.Common.Mode = CLIENT_MODE_HTTP
	c.Http.MainServer.Url = "https://example.com"
	c.Http.MainServer.AuthMethod = HTTP_AUTH_TOKEN
	c.Http.MainServer.Token = "secret"
	c.Certificates = []ClientCertificate{
		{Name: "x", Domains: []string{"example.com"}, Actions: []UpdateActionConfig{&FileAction{SavePath: "/tmp"}}},
	}
	err := c.Validate(nil)
	if err != nil {
		t.Fatalf("token auth should not require mtls files: %v", err)
	}
}

func TestClientHttpServerValidateAuthMethod(t *testing.T) {
	for _, method := range []string{"", "mTLS", "none"} {
		s := &ClientHttpServer{Url: "https://example.com", AuthMethod: method}
		if err := s.Validate(); err == nil {
			t.Fatalf("authMethod %q: expected error", method)
		}
	}
}

func collisionConfig(mode string, certs ...ClientCertificate) *ClientConfig {
	c := &ClientConfig{}
	c.SetDefault()
	c.Common.Mode = mode
	c.Http.MainServer.Url = "https://example.com"
	c.Certificates = certs
	return c
}

func fileCert(name, savePath string, domains ...string) ClientCertificate {
	return ClientCertificate{Name: name, Domains: domains, Actions: []UpdateActionConfig{&FileAction{SavePath: savePath}}}
}

func TestClientConfigValidateCollisions(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		mode  string
		certs []ClientCertificate
		want  string
	}{
		{"same domain set", CLIENT_MODE_HTTP, []ClientCertificate{
			fileCert("a", "/tmp/a", "example.com", "www.example.com"),
			fileCert("b", "/tmp/b", "WWW.example.com.", "example.com"),
		}, "duplicates the domain set"},
		{"same file path", CLIENT_MODE_HTTP, []ClientCertificate{
			fileCert("x", "/tmp/certs", "a.example.com"),
			fileCert("x", "/tmp/certs/", "b.example.com"),
		}, "also writes"},
		{"same file path in one certificate", CLIENT_MODE_HTTP, []ClientCertificate{
			{Name: "x", Domains: []string{"a.example.com"}, Actions: []UpdateActionConfig{
				&FileAction{SavePath: "/tmp/certs"}, &FileAction{SavePath: "/tmp/certs"},
			}},
		}, "also writes"},
		{"relative and absolute path to one file", CLIENT_MODE_HTTP, []ClientCertificate{
			fileCert("x", "certs", "a.example.com"),
			fileCert("x", filepath.Join(wd, "certs"), "b.example.com"),
		}, "also writes"},
	}
	for _, tc := range cases {
		err := collisionConfig(tc.mode, tc.certs...).Validate(nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestClientConfigValidateDuplicateNames(t *testing.T) {
	certs := []ClientCertificate{
		fileCert("x", "/tmp/a", "a.example.com"),
		fileCert("x", "/tmp/b", "b.example.com"),
	}
	if err := collisionConfig(CLIENT_MODE_HTTP, certs...).Validate(nil); err != nil {
		t.Fatalf("http mode allows repeated names: %v", err)
	}

	c := collisionConfig(CLIENT_MODE_GRPC, certs...)
	c.GRPC.MainServer.Server = "localhost:10002"
	err := c.Validate(nil)
	if err == nil || !strings.Contains(err.Error(), "duplicate certificate name") {
		t.Fatalf("grpc mode: err = %v", err)
	}
}

func TestClientConfigSetDefault(t *testing.T) {
	c := &ClientConfig{}
	c.SetDefault()

	if c.Common.Mode != CLIENT_MODE_HTTP {
		t.Errorf("default mode: got %s want %s", c.Common.Mode, CLIENT_MODE_HTTP)
	}
	if c.Common.RetryCount != 5 {
		t.Errorf("default retryCount: got %d want 5", c.Common.RetryCount)
	}
	if c.Common.ReconnectInterval != "10m" {
		t.Errorf("default reconnectInterval: got %s want 10m", c.Common.ReconnectInterval)
	}
	if c.Http.MainServer.AuthMethod != HTTP_AUTH_TOKEN {
		t.Errorf("default http main authMethod: got %s want %s", c.Http.MainServer.AuthMethod, HTTP_AUTH_TOKEN)
	}
	if c.Http.StandbyServer.AuthMethod != HTTP_AUTH_TOKEN {
		t.Errorf("default http standby authMethod: got %s want %s", c.Http.StandbyServer.AuthMethod, HTTP_AUTH_TOKEN)
	}
}

func TestClientConfigValidateMultipleErrors(t *testing.T) {
	c := &ClientConfig{}
	c.SetDefault()
	c.Common.ReconnectInterval = "bad"
	c.Common.Mode = "unknown"
	// No certificates → error too.

	err := c.Validate(nil)
	if err == nil {
		t.Fatal("expected multiple errors")
	}
	msg := err.Error()
	if !strings.Contains(msg, "ReconnectInterval") {
		t.Errorf("missing ReconnectInterval error in: %s", msg)
	}
	if !strings.Contains(msg, "unsupported mode") {
		t.Errorf("missing unsupported mode error in: %s", msg)
	}
	if !strings.Contains(msg, "no certificate configured") {
		t.Errorf("missing no certificate configured error in: %s", msg)
	}
}

func TestClientCertificateValidateRejectsInvalidNames(t *testing.T) {
	for _, domains := range [][]string{
		{"a.example.com\x00b.example.com"},
		{"exa mple.com"},
		{"*.*.example.com"},
		// Canonical would drop or fix these; they must be rejected first.
		{"example.com", ""},
		{"example.com", "."},
		{"example.com.."},
		{"\u212a.example.com"},
	} {
		c := &ClientCertificate{Name: "x", Domains: domains}
		if err := c.Validate(&validatingConfiguration{acceptEmptyUpdateActions: true}); !errors.Is(err, domain.ErrInvalidName) {
			t.Fatalf("domains %q: err = %v, want ErrInvalidName", domains, err)
		}
	}
}

func TestClientConfigTrustedRoots(t *testing.T) {
	dir := t.TempDir()
	chain, key := selfSignedCA(t)
	rootsPath := filepath.Join(dir, "trusted-roots.pem")
	bundlePath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(rootsPath, chain, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundlePath, append(chain, key...), 0o600); err != nil {
		t.Fatal(err)
	}

	validate := func(roots []string) (*ClientConfig, error) {
		var c ClientConfig
		c.SetDefault()
		c.Common.TrustedRoots = roots
		return &c, c.Validate([]ValidatingOption{WithAcceptEmptyCertificatesList(true)})
	}

	if c, _ := validate(nil); c.Common.Roots != nil {
		t.Fatal("no trustedRoots should leave Roots nil")
	}
	c, err := validate([]string{rootsPath})
	if err != nil && strings.Contains(err.Error(), "trustedRoots") {
		t.Fatalf("valid trustedRoots: %v", err)
	}
	if c.Common.Roots == nil {
		t.Fatal("trustedRoots not loaded")
	}
	for spec, want := range map[string]string{
		filepath.Join(dir, "missing.pem"): `trustedRoots: read "` + filepath.Join(dir, "missing.pem") + `"`,
		bundlePath:                        "holds a private key",
	} {
		if _, err := validate([]string{spec}); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("trustedRoots %s: err = %v, want it to contain %q", spec, err, want)
		}
	}

	var fromTOML ClientConfig
	if _, err := toml.Decode("[Common]\ntrustedRoots = [\"system\", \"/etc/certdx/trusted-roots.pem\"]\n", &fromTOML); err != nil {
		t.Fatal(err)
	}
	if got := fromTOML.Common.TrustedRoots; len(got) != 2 || got[0] != "system" {
		t.Fatalf("decoded trustedRoots %q", got)
	}
}
