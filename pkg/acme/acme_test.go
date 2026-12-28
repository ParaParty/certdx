package acme

import (
	"testing"

	"github.com/go-acme/lego/v4/certcrypto"

	"pkg.para.party/certdx/pkg/config"
)

func TestNewLegoConfigUsesP384(t *testing.T) {
	legoConfig := newLegoConfig(
		&ACMEUser{Email: "admin@example.com"},
		&config.ServerConfig{ACME: config.ACMEConfig{Provider: "r3"}},
	)

	if legoConfig.Certificate.KeyType != certcrypto.EC384 {
		t.Fatalf("certificate key type = %q, want %q", legoConfig.Certificate.KeyType, certcrypto.EC384)
	}
}
