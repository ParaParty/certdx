package certverify

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReviewPublicRootInput(t *testing.T) {
	now := time.Now()
	names := []string{"a.example.com"}
	ca := newCA(t, "private test root", nil)
	leaf, key := ca.leaf(t, names, now.Add(-time.Minute), now.Add(time.Hour))
	if leaf.IsCA {
		t.Fatal("wrong test fixture")
	}
	for _, tc := range []struct {
		name  string
		data  []byte
		valid bool
	}{
		{"root", join(ca.cert), true},
		{"end-entity", join(leaf), false},
		{"mixed", join(ca.cert, leaf), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "trusted.pem")
			if err := os.WriteFile(p, tc.data, 0600); err != nil {
				t.Fatal(err)
			}
			pool, err := LoadRoots([]string{p})
			if tc.valid && err != nil {
				t.Fatal(err)
			}
			if !tc.valid && err != nil {
				return
			}
			if pool == nil {
				t.Fatal("missing root pool")
			}
			_, verifyErr := Received(join(leaf), key, names, pool, now)
			if !tc.valid {
				t.Errorf("accepted non-CA input, verification result=%v", verifyErr)
			} else if verifyErr != nil {
				t.Fatal(verifyErr)
			}
		})
	}
}

func TestReviewExactCertificateContract(t *testing.T) {
	names := []string{"a.example.com"}
	emptyEKU, err := asn1.Marshal([]asn1.ObjectIdentifier{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		edit  func(*x509.Certificate)
		valid bool
	}{
		{"without EKU", func(c *x509.Certificate) { c.ExtKeyUsage = nil }, true},
		{"empty EKU sequence", func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: emptyEKU}}
		}, false},
		{"blank extra DNS SAN", func(c *x509.Certificate) { c.DNSNames = append(c.DNSNames, "") }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc, k := issue(t, names, tc.edit)
			_, a := Issued(fc, k, names)
			_, b := Received(fc, k, names, nil, time.Now())
			if (a == nil) != tc.valid || (b == nil) != tc.valid {
				t.Errorf("expected accepted=%v, Issued=%v, Received=%v", tc.valid, a, b)
			}
		})
	}
}
