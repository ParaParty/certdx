package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"

	"pkg.para.party/certdx/pkg/config"
)

func TestLegoKeyType(t *testing.T) {
	for keyType, want := range map[config.ACMEKeyType]certcrypto.KeyType{
		config.KeyTypeP384: certcrypto.EC384,
		config.KeyTypeP256: certcrypto.EC256,
		"":                 certcrypto.EC384,
	} {
		if got := legoKeyType(keyType); got != want {
			t.Errorf("legoKeyType(%q) = %s, want %s", keyType, got, want)
		}
	}
}

// leafCurve obtains one mock cert and returns the curve of its key,
// checking that the certificate and the private key agree.
func leafCurve(t *testing.T, o Obtainer) elliptic.Curve {
	t.Helper()
	chain, keyPEM, err := o.Obtain(context.Background(), []string{"example.com"}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(chain)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("leaf key is %T, want ECDSA", leaf.PublicKey)
	}
	block, _ = pem.Decode(keyPEM)
	priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !priv.(*ecdsa.PrivateKey).PublicKey.Equal(pub) {
		t.Fatal("private key does not match the certificate")
	}
	return pub.Curve
}

func TestMockIssuesP384ByDefault(t *testing.T) {
	if got := leafCurve(t, NewMockACME(time.Hour)); got != elliptic.P384() {
		t.Fatalf("mock leaf curve = %s, want P-384", got.Params().Name)
	}
}

func TestMakeACMEMockHonoursKeyType(t *testing.T) {
	for keyType, want := range map[config.ACMEKeyType]elliptic.Curve{
		config.KeyTypeP384: elliptic.P384(),
		config.KeyTypeP256: elliptic.P256(),
	} {
		var c config.ServerConfig
		c.SetDefault()
		c.ACME.Provider = "mock"
		c.ACME.KeyType = keyType
		o, err := MakeACME(&c)
		if err != nil {
			t.Fatalf("MakeACME(keyType %q): %v", keyType, err)
		}
		if got := leafCurve(t, o); got != want {
			t.Errorf("keyType %q: leaf curve = %s, want %s", keyType, got.Params().Name, want.Params().Name)
		}
	}
}
