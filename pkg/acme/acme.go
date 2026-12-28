package acme

import (
	"context"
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

const acmeCertificateKeyType = certcrypto.EC384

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

func newLegoConfig(user *ACMEUser, c *config.ServerConfig) *lego.Config {
	legoConfig := lego.NewConfig(user)
	legoConfig.CADirURL = acmeproviders.URL(c.ACME.Provider)
	legoConfig.Certificate.KeyType = acmeCertificateKeyType
	return legoConfig
}

func MakeACME(c *config.ServerConfig) (Obtainer, error) {
	legolog.Logger = &logging.LegoLogger{}

	if acmeproviders.IsMock(c.ACME.Provider) {
		return NewMockACME(c.ACME.CertLifeTimeDuration), nil
	}

	user, err := makeACMEUser(c)
	if err != nil {
		return nil, err
	}

	instance := &ACME{
		needNotAfter: acmeproviders.IsGoogle(c.ACME.Provider),
	}
	legoConfig := newLegoConfig(user, c)

	instance.Client, err = lego.NewClient(legoConfig)
	if err != nil {
		return nil, fmt.Errorf("unexpected error constructing acme client: %w", err)
	}

	err = SetChallenger(legoConfig, instance, c)
	if err != nil {
		return nil, err
	}

	return instance, nil
}
