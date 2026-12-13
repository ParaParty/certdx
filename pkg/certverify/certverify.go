// Package certverify checks that a certificate certdx hands out is the one
// that was asked for (security audit V3). The server runs it on what the
// CA issued and on what it loads from cache.json; the client runs it on
// what it receives.
//
// Names are compared exactly: a certificate for example.com does not
// serve foo.example.com here, unlike the allow-list matching of
// domain.CertCovers, which is configuration semantics and not TLS host
// name verification.
package certverify

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"pkg.para.party/certdx/pkg/domain"
)

// ErrMismatch is wrapped by every error saying a certificate is not the
// one requested.
var ErrMismatch = errors.New("certificate does not match the request")

// ExactSANs checks that leaf names exactly the requested domains: every
// DNS SAN, as written, is a valid name (domain.ValidateName), the SANs
// canonicalized equal domain.Canonical(domains) as sets, and there are no
// IP, URI or email SANs. certdx only asks for DNS names, so any extra SAN
// would let the key serve more than was requested. Validating first
// keeps Canonical from silently dropping a blank SAN.
func ExactSANs(leaf *x509.Certificate, domains []string) error {
	if n := len(leaf.IPAddresses) + len(leaf.URIs) + len(leaf.EmailAddresses); n > 0 {
		return fmt.Errorf("%w: %d SANs that are not DNS names", ErrMismatch, n)
	}
	for _, name := range leaf.DNSNames {
		if err := domain.ValidateName(name); err != nil {
			return fmt.Errorf("%w: DNS SAN: %w", ErrMismatch, err)
		}
	}
	want := domain.Canonical(domains)
	got := domain.Canonical(leaf.DNSNames)
	if !slices.Equal(got, want) {
		return fmt.Errorf("%w: names %q, requested %q", ErrMismatch, got, want)
	}
	return nil
}

// oidExtKeyUsage is the extended key usage extension, RFC 5280 4.2.1.12.
var oidExtKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}

// ServerAuth checks that leaf may serve TLS: it has no extended key usage
// extension (which allows any use), or the extension lists serverAuth.
// An extension present but empty is malformed (RFC 5280 requires at least
// one purpose) and refused; the parsed fields cannot tell it from absent,
// so the raw extensions are checked.
func ServerAuth(leaf *x509.Certificate) error {
	if slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return nil
	}
	present := slices.ContainsFunc(leaf.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidExtKeyUsage) })
	if !present {
		return nil
	}
	return fmt.Errorf("%w: extended key usage does not include serverAuth", ErrMismatch)
}

// KeyPair parses a PEM fullchain and key, checks that the key belongs to
// the first certificate, and returns that leaf.
func KeyPair(fullchain, key []byte) (*x509.Certificate, error) {
	pair, err := tls.X509KeyPair(fullchain, key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMismatch, err)
	}
	if pair.Leaf != nil {
		return pair.Leaf, nil
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMismatch, err)
	}
	return leaf, nil
}

// Issued runs KeyPair, ExactSANs and ServerAuth: the checks for a
// certificate the server issued for domains or loaded from its cache.
// It returns the leaf.
func Issued(fullchain, key []byte, domains []string) (*x509.Certificate, error) {
	leaf, err := KeyPair(fullchain, key)
	if err != nil {
		return nil, err
	}
	if err := ExactSANs(leaf, domains); err != nil {
		return nil, err
	}
	if err := ServerAuth(leaf); err != nil {
		return nil, err
	}
	return leaf, nil
}

// ErrUnusable is wrapped by every error saying a certificate cannot be
// used now: outside its validity period, a broken chain, or not trusted.
var ErrUnusable = errors.New("certificate unusable")

// Validity checks that now lies within leaf's validity period.
func Validity(leaf *x509.Certificate, now time.Time) error {
	if now.Before(leaf.NotBefore) {
		return fmt.Errorf("%w: not valid before %s", ErrUnusable, leaf.NotBefore.Format(time.RFC3339))
	}
	if !now.Before(leaf.NotAfter) {
		return fmt.Errorf("%w: expired at %s", ErrUnusable, leaf.NotAfter.Format(time.RFC3339))
	}
	return nil
}

// Chain parses every CERTIFICATE block of a PEM fullchain, leaf first.
func Chain(fullchain []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for rest := fullchain; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnusable, err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%w: no certificate in chain", ErrUnusable)
	}
	return certs, nil
}

// ChainStructure checks that each certificate of chain is signed by the
// next one. This is not trust: it only catches certificates given out of
// order or not belonging together. A chain cut short, or a lone
// self-signed leaf, still passes; see Trusted.
func ChainStructure(chain []*x509.Certificate) error {
	for i := 0; i+1 < len(chain); i++ {
		if err := chain[i].CheckSignatureFrom(chain[i+1]); err != nil {
			return fmt.Errorf("%w: chain certificate %d is not signed by certificate %d: %w", ErrUnusable, i, i+1, err)
		}
	}
	return nil
}

// Trusted checks that a valid path for serverAuth leads from chain's leaf
// to one of roots, using the rest of chain as intermediates.
func Trusted(chain []*x509.Certificate, roots *x509.CertPool, now time.Time) error {
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return fmt.Errorf("%w: not trusted: %w", ErrUnusable, err)
	}
	return nil
}

// Received runs every check a client makes before using a certificate
// for domains: Issued, Validity, ChainStructure, and Trusted when roots
// is not nil. It returns the leaf.
func Received(fullchain, key []byte, domains []string, roots *x509.CertPool, now time.Time) (*x509.Certificate, error) {
	leaf, err := Issued(fullchain, key, domains)
	if err != nil {
		return nil, err
	}
	if err := Validity(leaf, now); err != nil {
		return nil, err
	}
	chain, err := Chain(fullchain)
	if err != nil {
		return nil, err
	}
	if err := ChainStructure(chain); err != nil {
		return nil, err
	}
	if roots != nil {
		if err := Trusted(chain, roots, now); err != nil {
			return nil, err
		}
	}
	return leaf, nil
}

// SystemRoots names the system root store in LoadRoots.
const SystemRoots = "system"

// LoadRoots builds the pool for Trusted from specs, each SystemRoots or
// the path of a PEM file of CA certificates. A file must hold at least
// one certificate, every certificate must be a CA, and it must hold no
// private key: it is meant for public CA certificates only, never a
// bundle like mtls/ca.pem.
func LoadRoots(specs []string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if slices.Contains(specs, SystemRoots) {
		sys, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("trustedRoots: load system roots: %w", err)
		}
		pool = sys
	}
	for _, path := range specs {
		if path == SystemRoots {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("trustedRoots: read %q: %w", path, err)
		}
		found := 0
		for rest := data; ; {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			switch {
			case strings.Contains(block.Type, "PRIVATE KEY"):
				return nil, fmt.Errorf("trustedRoots: %q holds a private key; give a file of CA certificates only", path)
			case block.Type == "CERTIFICATE":
				cert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					return nil, fmt.Errorf("trustedRoots: parse %q: %w", path, err)
				}
				// A leaf in the pool would be trusted as its own root.
				if !cert.BasicConstraintsValid || !cert.IsCA {
					return nil, fmt.Errorf("trustedRoots: %q holds a certificate that is not a CA (subject %q); give a file of CA certificates only", path, cert.Subject.String())
				}
				pool.AddCert(cert)
				found++
			}
		}
		if found == 0 {
			return nil, fmt.Errorf("trustedRoots: no certificates found in %q", path)
		}
	}
	return pool, nil
}
