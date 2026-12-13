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
	"errors"
	"fmt"
	"slices"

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
