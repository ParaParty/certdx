package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"
)

func TestMockACMEUsesP384(t *testing.T) {
	fullchain, keyPEM, err := NewMockACME(time.Hour).Obtain(
		context.Background(), []string{"example.com"}, time.Time{},
	)
	if err != nil {
		t.Fatalf("Obtain: %v", err)
	}

	certBlock, _ := pem.Decode(fullchain)
	if certBlock == nil {
		t.Fatal("no certificate PEM block in fullchain")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	certKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("certificate public key type = %T, want *ecdsa.PublicKey", cert.PublicKey)
	}
	if certKey.Curve != elliptic.P384() {
		t.Fatalf("certificate curve = %s, want P-384", certKey.Curve.Params().Name)
	}
	if cert.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Fatalf("certificate signature algorithm = %v, want ECDSAWithSHA384", cert.SignatureAlgorithm)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		t.Fatal("no private key PEM block")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatalf("parse private key: %v", err)
	}
	priv, ok := parsedKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("private key type = %T, want *ecdsa.PrivateKey", parsedKey)
	}
	if priv.Curve != elliptic.P384() {
		t.Fatalf("private key curve = %s, want P-384", priv.Curve.Params().Name)
	}
}
