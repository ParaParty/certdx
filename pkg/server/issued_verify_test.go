package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pkg.para.party/certdx/pkg/certverify"
	"pkg.para.party/certdx/pkg/domain"
)

// craftCert self-signs a leaf for dns, valid for a day, after edit
// changes its template.
func craftCert(t *testing.T, dns []string, edit func(*x509.Certificate)) (chain, key []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "crafted"},
		DNSNames:     dns,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if edit != nil {
		edit(tmpl)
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

// cannedObtainer returns the same chain and key for every order.
type cannedObtainer struct {
	chain, key []byte
	orders     int
}

func (c *cannedObtainer) Obtain(context.Context, []string, time.Time) ([]byte, []byte, error) {
	c.orders++
	return c.chain, c.key, nil
}

type badIssue struct {
	name       string
	chain, key []byte
}

// badIssues are certs a CA might wrongly return for a.example.com +
// b.example.com.
func badIssues(t *testing.T) []badIssue {
	req := []string{"a.example.com", "b.example.com"}
	out := []badIssue{}
	add := func(name string, dns []string, edit func(*x509.Certificate)) {
		chain, key := craftCert(t, dns, edit)
		out = append(out, badIssue{name, chain, key})
	}
	add("extra SAN", append(req, "c.example.com"), nil)
	add("missing SAN", req[:1], nil)
	add("parent-domain SAN", []string{"example.com"}, nil)
	add("wildcard SAN", []string{"*.example.com"}, nil)
	add("IP SAN", req, func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("192.0.2.1")} })
	add("client-only EKU", req, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} })
	chain, _ := craftCert(t, req, nil)
	_, otherKey := craftCert(t, req, nil)
	out = append(out, badIssue{"foreign key", chain, otherKey})
	return out
}

func TestRenewRejectsCertNotMatchingOrder(t *testing.T) {
	req := []string{"a.example.com", "b.example.com"}
	for _, bad := range badIssues(t) {
		t.Run(bad.name, func(t *testing.T) {
			s := makeTestServer("", "/", []string{"example.com"})
			s.certStore = makeTempCertStore(t)
			s.Config.ACME.CertLifeTimeDuration = time.Hour
			s.Config.ACME.RenewTimeLeftDuration = time.Hour
			s.acme = &cannedObtainer{chain: bad.chain, key: bad.key}

			entry := newCertEntry(req)
			obtained, err := s.renew(context.Background(), entry)
			if obtained || !errors.Is(err, certverify.ErrMismatch) {
				t.Fatalf("renew: obtained=%v err=%v, want ErrMismatch", obtained, err)
			}
			cert, version := entry.Snapshot()
			if version != 0 || len(cert.FullChain) != 0 {
				t.Fatalf("rejected cert was published: version %d", version)
			}
			if _, err := os.Stat(s.certStore.path); !os.IsNotExist(err) {
				t.Fatalf("rejected cert was written to cache.json (stat err %v)", err)
			}
			// A failed order: backed off like any other.
			if entry.failures != 1 || entry.nextOrder().IsZero() {
				t.Fatalf("failures=%d retryAt=%s, want a backoff", entry.failures, entry.nextOrder())
			}
		})
	}
}

func TestCertStoreLoadDropsCertsNotMatchingDomains(t *testing.T) {
	req := []string{"a.example.com", "b.example.com"}
	path := filepath.Join(t.TempDir(), "cache.json")
	good := mintCert(t, time.Hour, req...)
	entries := map[domain.Key]*certStoreEntry{1: {Domains: req, Cert: good}}
	for i, bad := range badIssues(t) {
		// Each bad cert under its own set so none shadows another.
		domains := []string{"a.example.com", "b.example.com", string(rune('c'+i)) + ".example.com"}
		if bad.name == "extra SAN" {
			domains = req[:1] // the cert is good for a, b and c
		}
		entries[domain.Key(i+2)] = &certStoreEntry{
			Domains: domains,
			Cert:    CertT{FullChain: bad.chain, Key: bad.key, ValidBefore: time.Now().Add(time.Hour)},
		}
	}
	legacySave(t, path, entries)

	s := startServerOn(t, path)
	if n := len(s.certCache.entries); n != 1 {
		t.Fatalf("cache holds %d entries, want only the matching one", n)
	}
	if _, err := s.certCache.get(req); err != nil {
		t.Fatal(err)
	}
	// Startup rewrote the file without them.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var onDisk map[string]json.RawMessage
	if err := json.Unmarshal(data, &onDisk); err != nil {
		t.Fatal(err)
	}
	if len(onDisk) != 1 {
		t.Fatalf("cache.json holds %d entries after startup, want 1", len(onDisk))
	}
}
