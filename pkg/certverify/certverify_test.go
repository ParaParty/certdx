package certverify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"
)

// issue self-signs a leaf for dns after edit changes its template, and
// returns PEM chain and key.
func issue(t *testing.T, dns []string, edit func(*x509.Certificate)) (chain, key []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		DNSNames:     dns,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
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

func TestIssued(t *testing.T) {
	ip := func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("192.0.2.1")} }
	uri := func(c *x509.Certificate) { c.URIs = []*url.URL{{Scheme: "spiffe", Host: "example.com"}} }
	email := func(c *x509.Certificate) { c.EmailAddresses = []string{"a@example.com"} }
	clientOnly := func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }
	noEKU := func(c *x509.Certificate) { c.ExtKeyUsage = nil }
	bothEKU := func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	}
	emptyEKU := func(c *x509.Certificate) {
		c.ExtKeyUsage = nil
		c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: []byte{0x30, 0x00}}}
	}
	unknownEKU := func(c *x509.Certificate) {
		c.ExtKeyUsage = nil
		c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4}}
	}

	for _, tc := range []struct {
		name      string
		sans      []string
		edit      func(*x509.Certificate)
		requested []string
		ok        bool
	}{
		{"exact", []string{"a.example.com", "b.example.com"}, nil, []string{"a.example.com", "b.example.com"}, true},
		{"order, case and trailing dot", []string{"B.example.com", "a.example.com"}, nil, []string{"b.example.com.", "A.EXAMPLE.COM"}, true},
		{"wildcard by name", []string{"*.example.com"}, nil, []string{"*.example.com"}, true},
		{"no EKU", []string{"a.example.com"}, noEKU, []string{"a.example.com"}, true},
		{"server and client EKU", []string{"a.example.com"}, bothEKU, []string{"a.example.com"}, true},

		{"extra SAN", []string{"a.example.com", "b.example.com"}, nil, []string{"a.example.com"}, false},
		{"missing SAN", []string{"a.example.com"}, nil, []string{"a.example.com", "b.example.com"}, false},
		{"another domain", []string{"evil.com"}, nil, []string{"a.example.com"}, false},
		{"parent domain", []string{"example.com"}, nil, []string{"foo.example.com"}, false},
		{"wildcard for a subdomain", []string{"*.example.com"}, nil, []string{"foo.example.com"}, false},
		{"subdomain for a wildcard", []string{"foo.example.com"}, nil, []string{"*.example.com"}, false},
		{"no SANs", nil, nil, []string{"a.example.com"}, false},
		{"IP SAN", []string{"a.example.com"}, ip, []string{"a.example.com"}, false},
		{"URI SAN", []string{"a.example.com"}, uri, []string{"a.example.com"}, false},
		{"email SAN", []string{"a.example.com"}, email, []string{"a.example.com"}, false},
		{"client-only EKU", []string{"a.example.com"}, clientOnly, []string{"a.example.com"}, false},
		{"unknown EKU only", []string{"a.example.com"}, unknownEKU, []string{"a.example.com"}, false},
		{"empty EKU extension", []string{"a.example.com"}, emptyEKU, []string{"a.example.com"}, false},
		{"extra blank DNS SAN", []string{"a.example.com", ""}, nil, []string{"a.example.com"}, false},
		{"extra dot DNS SAN", []string{"a.example.com", "."}, nil, []string{"a.example.com"}, false},
		{"invalid DNS SAN", []string{"a.example.com", "a..example.com"}, nil, []string{"a.example.com"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain, key := issue(t, tc.sans, tc.edit)
			leaf, err := Issued(chain, key, tc.requested)
			if tc.ok {
				if err != nil || leaf == nil {
					t.Fatalf("Issued: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrMismatch) {
				t.Fatalf("Issued: err = %v, want ErrMismatch", err)
			}
		})
	}
}

func TestIssuedRejectsForeignKey(t *testing.T) {
	chain, _ := issue(t, []string{"a.example.com"}, nil)
	_, otherKey := issue(t, []string{"a.example.com"}, nil)
	if _, err := Issued(chain, otherKey, []string{"a.example.com"}); !errors.Is(err, ErrMismatch) {
		t.Fatalf("err = %v, want ErrMismatch", err)
	}
}

func TestIssuedRejectsGarbage(t *testing.T) {
	chain, key := issue(t, []string{"a.example.com"}, nil)
	for name, in := range map[string][2][]byte{
		"empty":    {nil, nil},
		"no chain": {[]byte("not pem"), key},
		"no key":   {chain, []byte("not pem")},
		"swapped":  {key, chain},
	} {
		if _, err := Issued(in[0], in[1], []string{"a.example.com"}); !errors.Is(err, ErrMismatch) {
			t.Errorf("%s: err = %v, want ErrMismatch", name, err)
		}
	}
}
