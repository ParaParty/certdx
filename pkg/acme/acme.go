package acme

import (
	"context"
	"crypto/elliptic"
	"fmt"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	legolog "github.com/go-acme/lego/v4/log"

	"pkg.para.party/certdx/pkg/acme/acmeproviders"
	"pkg.para.party/certdx/pkg/config"
	"pkg.para.party/certdx/pkg/logging"
)

// Obtainer is the minimal interface the server uses to fetch certificates.
// It is satisfied by both the real *ACME (lego-backed) and the in-process
// MockACME used by the e2e test suite.
//
// Each Obtain is a single order; the server decides when to retry. The
// underlying lego client is not context-aware, so ctx is only checked
// before the order starts.
type Obtainer interface {
	Obtain(ctx context.Context, domains []string, deadline time.Time) (fullchain, key []byte, err error)
}

type ACME struct {
	Client       *lego.Client
	needNotAfter bool
}

func (a *ACME) Obtain(ctx context.Context, domains []string, deadline time.Time) (fullchain, key []byte, err error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	request := certificate.ObtainRequest{
		Domains: domains,
		Bundle:  true,
	}
	if a.needNotAfter {
		request.NotAfter = deadline
	}

	certificates, err := a.Client.Certificate.Obtain(request)
	if err != nil {
		return nil, nil, fmt.Errorf("failed obtaining cert: %w", err)
	}

	return certificates.Certificate, certificates.PrivateKey, nil
}

// legoKeyType maps ACME.keyType to the key lego generates for each order.
// Anything but an explicit "p256" gets P-384; the config rejects other
// values before this runs.
func legoKeyType(keyType config.ACMEKeyType) certcrypto.KeyType {
	if keyType == config.KeyTypeP256 {
		return certcrypto.EC256
	}
	return certcrypto.EC384
}

// curveFor is legoKeyType for the mock provider.
func curveFor(keyType config.ACMEKeyType) elliptic.Curve {
	if keyType == config.KeyTypeP256 {
		return elliptic.P256()
	}
	return elliptic.P384()
}

func MakeACME(c *config.ServerConfig) (Obtainer, error) {
	legolog.Logger = &logging.LegoLogger{}

	if acmeproviders.IsMock(c.ACME.Provider) {
		m := NewMockACME(c.ACME.CertLifeTimeDuration)
		m.curve = curveFor(c.ACME.KeyType)
		return m, nil
	}

	user, err := makeACMEUser(c)
	if err != nil {
		return nil, err
	}

	instance := &ACME{
		needNotAfter: acmeproviders.IsGoogle(c.ACME.Provider),
	}
	config := lego.NewConfig(user)
	config.CADirURL = acmeproviders.URL(c.ACME.Provider)
	// The account key is separate and stays as it was created (P-384).
	config.Certificate.KeyType = legoKeyType(c.ACME.KeyType)

	instance.Client, err = lego.NewClient(config)
	if err != nil {
		return nil, fmt.Errorf("unexpected error constructing acme client: %w", err)
	}

	err = SetChallenger(config, instance, c)
	if err != nil {
		return nil, err
	}

	return instance, nil
}
