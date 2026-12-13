package certverify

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
	"strings"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func pemCert(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func newCA(t *testing.T, name string, parent *testCA) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert, key}
}

// leaf issues a serverAuth leaf for dns from ca, valid from notBefore to
// notAfter, and returns it with its PEM key.
func (ca *testCA) leaf(t *testing.T, dns []string, notBefore, notAfter time.Time) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: dns[0]},
		DNSNames:     dns,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func join(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pemCert(c)...)
	}
	return out
}

func TestReceived(t *testing.T) {
	now := time.Now()
	root := newCA(t, "root", nil)
	inter := newCA(t, "intermediate", root)
	other := newCA(t, "other root", nil)
	names := []string{"a.example.com"}
	leaf, key := inter.leaf(t, names, now.Add(-time.Minute), now.Add(time.Hour))
	expired, expiredKey := inter.leaf(t, names, now.Add(-2*time.Hour), now.Add(-time.Hour))
	future, futureKey := inter.leaf(t, names, now.Add(time.Hour), now.Add(2*time.Hour))
	selfChain, selfKey := issue(t, names, nil)

	roots := x509.NewCertPool()
	roots.AddCert(root.cert)

	for _, tc := range []struct {
		name       string
		chain, key []byte
		roots      *x509.CertPool
		want       error
	}{
		{"full chain, structure only", join(leaf, inter.cert), key, nil, nil},
		{"full chain with root, structure only", join(leaf, inter.cert, root.cert), key, nil, nil},
		{"full chain, trusted", join(leaf, inter.cert), key, roots, nil},
		// The structural check cannot see a chain cut short; trust can.
		{"leaf alone, structure only", join(leaf), key, nil, nil},
		{"leaf alone, trusted", join(leaf), key, roots, ErrUnusable},
		{"self-signed leaf, structure only", selfChain, selfKey, nil, nil},
		{"self-signed leaf, trusted", selfChain, selfKey, roots, ErrUnusable},
		{"wrong order", join(inter.cert, leaf), key, nil, ErrMismatch},
		{"unrelated intermediate", join(leaf, other.cert), key, nil, ErrUnusable},
		{"chain to another root", join(leaf, inter.cert), key, func() *x509.CertPool {
			p := x509.NewCertPool()
			p.AddCert(other.cert)
			return p
		}(), ErrUnusable},
		{"expired", join(expired, inter.cert), expiredKey, nil, ErrUnusable},
		{"not yet valid", join(future, inter.cert), futureKey, nil, ErrUnusable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Received(tc.chain, tc.key, names, tc.roots, now)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("Received: %v", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("Received: err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestLoadRoots(t *testing.T) {
	dir := t.TempDir()
	root := newCA(t, "root", nil)
	inter := newCA(t, "intermediate", root)
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	rootsPath := write("roots.pem", join(root.cert))
	leaf, key := inter.leaf(t, []string{"a.example.com"}, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))

	pool, err := LoadRoots([]string{rootsPath})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Received(join(leaf, inter.cert), key, []string{"a.example.com"}, pool, time.Now()); err != nil {
		t.Fatalf("cert under the loaded root: %v", err)
	}

	if _, err := LoadRoots([]string{SystemRoots, rootsPath}); err != nil {
		t.Fatalf("system + file: %v", err)
	}

	caKey, err := x509.MarshalECPrivateKey(root.key)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		spec string
		want string
	}{
		"missing file":  {filepath.Join(dir, "nope.pem"), `trustedRoots: read "` + filepath.Join(dir, "nope.pem") + `"`},
		"no certs":      {write("empty.pem", []byte("hello")), `trustedRoots: no certificates found in "` + filepath.Join(dir, "empty.pem") + `"`},
		"leaf only":     {write("leaf.pem", join(leaf)), "is not a CA"},
		"root and leaf": {write("mixed.pem", join(root.cert, leaf)), "is not a CA"},
		"bundle w/ key": {write("ca.pem", append(join(root.cert), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: caKey})...)), "holds a private key"},
	} {
		_, err := LoadRoots([]string{tc.spec})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to contain %q", name, err, tc.want)
		}
	}
}
