package tools

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"pkg.para.party/certdx/pkg/paths"
)

const (
	permBundle  os.FileMode = 0o600
	permCounter os.FileMode = 0o644

	// firstEntitySerial is the serial handed to the first entity cert.
	// RFC 5280 requires serials to be positive, so counting starts at 1.
	firstEntitySerial = 1
)

// counter holds the serial number for the next certificate to be issued.
// It is persisted to disk in the mTLS directory and incremented after every
// successful signing.
var counter big.Int

// defaultNotAfter is the expiry of every certificate issued without
// WithLifetime: effectively forever, as certdx has always done.
var defaultNotAfter = time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC)

// now is the issuance clock, swapped out by tests.
var now = time.Now

// Key types accepted by WithKeyType.
const (
	KeyTypeP384 = "p384"
	KeyTypeP256 = "p256"
)

// certOptions carries the tunable issuance parameters.
type certOptions struct {
	// lifetime, when non-zero, replaces defaultNotAfter with issuance
	// time + lifetime.
	lifetime time.Duration
	// curve is the curve of the generated key; P-384 unless WithKeyType
	// asks for P-256.
	curve elliptic.Curve
	err   error
}

// CertOption customizes certificate issuance. Passing none keeps the
// documented defaults, so existing callers stay source compatible.
type CertOption func(*certOptions)

// WithLifetime makes the issued certificate expire d after issuance
// instead of on defaultNotAfter. A non-positive d is an error.
func WithLifetime(d time.Duration) CertOption {
	return func(o *certOptions) {
		if d <= 0 {
			o.err = fmt.Errorf("certificate lifetime must be positive, got %s", d)
			return
		}
		o.lifetime = d
	}
}

// WithKeyType selects the curve of the generated key: KeyTypeP384 (the
// default) or KeyTypeP256, for peers that cannot use P-384 yet. Any
// other value is an error.
func WithKeyType(keyType string) CertOption {
	return func(o *certOptions) {
		switch keyType {
		case KeyTypeP384:
			o.curve = elliptic.P384()
		case KeyTypeP256:
			o.curve = elliptic.P256()
		default:
			o.err = fmt.Errorf("key type %q not supported, use %q or %q", keyType, KeyTypeP384, KeyTypeP256)
		}
	}
}

func buildOptions(opts []CertOption) (certOptions, error) {
	o := certOptions{curve: elliptic.P384()}
	for _, apply := range opts {
		apply(&o)
	}
	return o, o.err
}

// validity returns the NotBefore/NotAfter pair for a certificate issued
// at t. NotBefore is backdated to the start of the hour to tolerate clock
// skew; NotAfter counts from t itself, so a short lifetime can never
// produce a certificate that is already expired.
func (o certOptions) validity(t time.Time) (notBefore, notAfter time.Time) {
	notBefore = t.Truncate(1 * time.Hour)
	if o.lifetime > 0 {
		return notBefore, t.Add(o.lifetime)
	}
	return notBefore, defaultNotAfter
}

// newCASerial draws a random positive 128-bit serial for a self-signed
// CA, so it can never collide with the counter-issued entity serials.
func newCASerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	// RFC 5280 requires a positive serial number.
	return n.Add(n, big.NewInt(1)), nil
}

// MakeCA creates a self-signed CA bundle (cert + key in a single PEM file)
// at the default mTLS path. Fails if the file already exists to avoid
// clobbering an in-use CA.
func MakeCA(organization, commonName string, opts ...CertOption) error {
	o, err := buildOptions(opts)
	if err != nil {
		return err
	}

	caPath, err := paths.MtlsCAPath()
	if err != nil {
		return err
	}
	caCounterPath, err := paths.CACounterPath()
	if err != nil {
		return err
	}

	if paths.FileExists(caPath) {
		return fmt.Errorf("CA file already exists: %s", caPath)
	}

	priv, err := ecdsa.GenerateKey(o.curve, rand.Reader)
	if err != nil {
		return fmt.Errorf("generating CA key: %w", err)
	}

	serial, err := newCASerial()
	if err != nil {
		return fmt.Errorf("generating CA serial: %w", err)
	}

	notBefore, notAfter := o.validity(now())
	ca := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{organization},
			CommonName:   commonName,
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		// This CA only ever signs entity certs; forbid intermediates.
		// SignatureAlgorithm is left to Go, which matches the hash to
		// the key: ECDSA-SHA384 for P-384, ECDSA-SHA256 for P-256.
		MaxPathLen:     0,
		MaxPathLenZero: true,
	}

	caBytes, err := x509.CreateCertificate(rand.Reader, ca, ca, &priv.PublicKey, priv)
	if err != nil {
		return fmt.Errorf("self-signing CA: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshaling CA key: %w", err)
	}

	// The counter is written first: a crash between the two writes must
	// never leave a CA whose next serial is unknown (and reusable).
	counter.SetInt64(firstEntitySerial)
	if err := os.WriteFile(caCounterPath, []byte(counter.String()), permCounter); err != nil {
		return fmt.Errorf("writing serial counter: %w", err)
	}

	if err := writeBundle(caPath,
		pemBlock{"CERTIFICATE", caBytes},
		pemBlock{"PRIVATE KEY", keyDER},
	); err != nil {
		return err
	}

	fmt.Printf("Wrote CA bundle: %s\n", caPath)
	fmt.Printf("Wrote serial counter: %s\n", caCounterPath)
	return nil
}

func loadCA() (*x509.Certificate, crypto.PrivateKey, error) {
	caPath, err := paths.MtlsCAPath()
	if err != nil {
		return nil, nil, err
	}
	caCounterPath, err := paths.CACounterPath()
	if err != nil {
		return nil, nil, err
	}

	bundleData, err := os.ReadFile(caPath)
	if err != nil {
		return nil, nil, fmt.Errorf("reading CA bundle: %w", err)
	}
	caCounterData, err := os.ReadFile(caCounterPath)
	if err != nil {
		return nil, nil, fmt.Errorf("reading serial counter: %w", err)
	}

	certPEM, keyPEM := splitCertAndKeyPEM(bundleData)
	if certPEM == nil {
		return nil, nil, fmt.Errorf("no CERTIFICATE block in CA bundle: %s", caPath)
	}
	if keyPEM == nil {
		return nil, nil, fmt.Errorf("no PRIVATE KEY block in CA bundle: %s", caPath)
	}
	caPEM, err := certcrypto.ParsePEMCertificate(certPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing CA cert from bundle: %w", err)
	}
	caKey, err := certcrypto.ParsePEMPrivateKey(keyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing CA key from bundle: %w", err)
	}
	if _, ok := counter.SetString(string(caCounterData), 10); !ok {
		return nil, nil, fmt.Errorf("invalid serial number counter in %s", caCounterPath)
	}

	return caPEM, caKey, nil
}

func generateSubjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	b, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	var info struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	if _, err = asn1.Unmarshal(b, &info); err != nil {
		return nil, err
	}
	sum := sha1.Sum(info.SubjectPublicKey.Bytes)
	return sum[:], nil
}

// splitIPsAndDNS separates literal IP addresses out of a mixed list of
// DNS names and addresses. Literal IPs remain in the SANs as IPAddresses
// rather than DNSNames, as required by RFC 5280.
func splitIPsAndDNS(names []string) (dns []string, ips []net.IP) {
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, n)
		}
	}
	return
}

func makeCert(bundlePath, organization, commonName string,
	domains []string, extKeyUsage []x509.ExtKeyUsage, opts ...CertOption) error {

	o, err := buildOptions(opts)
	if err != nil {
		return err
	}

	counterPath, err := paths.CACounterPath()
	if err != nil {
		return err
	}

	if paths.FileExists(bundlePath) {
		return fmt.Errorf("bundle file already exists: %s", bundlePath)
	}

	caCert, caKey, err := loadCA()
	if err != nil {
		return fmt.Errorf("loading CA: %w", err)
	}

	dnsNames, ipAddresses := splitIPsAndDNS(domains)

	priv, err := ecdsa.GenerateKey(o.curve, rand.Reader)
	if err != nil {
		return fmt.Errorf("generating key: %w", err)
	}

	skid, err := generateSubjectKeyID(priv.Public())
	if err != nil {
		return fmt.Errorf("computing SKI: %w", err)
	}

	// Take a copy: the package-level counter is advanced below and must
	// not alias the serial embedded in the certificate.
	serial := new(big.Int).Set(&counter)
	if serial.Sign() <= 0 {
		// Counters written by pre-fix versions started at 0, which RFC
		// 5280 forbids and which duplicates the old CA serial.
		serial.SetInt64(firstEntitySerial)
	}

	notBefore, notAfter := o.validity(now())
	// A leaf outliving its CA stops verifying once the CA expires. Cap
	// the default expiry at the CA's; an explicit lifetime that
	// overshoots is a mistake worth surfacing instead.
	if notAfter.After(caCert.NotAfter) {
		if o.lifetime > 0 {
			return fmt.Errorf("certificate would expire at %s, after its CA (%s); use a shorter lifetime or re-issue the CA",
				notAfter.UTC().Format(time.RFC3339), caCert.NotAfter.UTC().Format(time.RFC3339))
		}
		notAfter = caCert.NotAfter
		fmt.Printf("Capping certificate expiry at the CA's: %s\n", notAfter.UTC().Format(time.RFC3339))
	}
	cert := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{organization},
			CommonName:   commonName,
		},
		DNSNames:     dnsNames,
		IPAddresses:  ipAddresses,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		ExtKeyUsage:  extKeyUsage,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		SubjectKeyId: skid,
	}

	// The signature follows the CA key, so a P-256 CA from an earlier
	// version keeps signing with ECDSA-SHA256, also over a P-384 leaf.
	certBytes, err := x509.CreateCertificate(rand.Reader, cert, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("signing certificate: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshaling private key: %w", err)
	}

	// Persist the advanced counter before the bundle: a crash in
	// between must burn a serial, never reuse one.
	next := new(big.Int).Add(serial, big.NewInt(1))
	if err := os.WriteFile(counterPath, []byte(next.String()), permCounter); err != nil {
		return fmt.Errorf("writing serial counter: %w", err)
	}
	counter.Set(next)

	// Entity bundle: entity cert + entity key + CA cert.
	if err := writeBundle(bundlePath,
		pemBlock{"CERTIFICATE", certBytes},
		pemBlock{"PRIVATE KEY", keyDER},
		pemBlock{"CERTIFICATE", caCert.Raw},
	); err != nil {
		return err
	}

	fmt.Printf("Wrote bundle: %s\n", bundlePath)
	return nil
}

// pemBlock pairs a PEM type with its DER-encoded bytes.
type pemBlock struct {
	typ   string
	bytes []byte
}

// splitCertAndKeyPEM scans a multi-block PEM bundle and returns the first
// CERTIFICATE block and the first PRIVATE KEY block, each re-encoded as a
// standalone PEM document.
func splitCertAndKeyPEM(data []byte) (certPEM, keyPEM []byte) {
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return
		}
		switch block.Type {
		case "CERTIFICATE":
			if certPEM == nil {
				certPEM = pem.EncodeToMemory(block)
			}
		case "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY":
			if keyPEM == nil {
				keyPEM = pem.EncodeToMemory(block)
			}
		}
		if certPEM != nil && keyPEM != nil {
			return
		}
	}
}

// writeBundle writes one or more PEM blocks to path as a single file with
// 0o600 permissions.
func writeBundle(path string, blocks ...pemBlock) error {
	var buf []byte
	for _, b := range blocks {
		buf = append(buf, pem.EncodeToMemory(&pem.Block{Type: b.typ, Bytes: b.bytes})...)
	}
	if err := os.WriteFile(path, buf, permBundle); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}

// MakeServerCert issues a named server certificate signed by the local CA.
// The certificate is valid until 2100 unless WithLifetime says otherwise.
func MakeServerCert(name, organization, commonName string, domains []string, opts ...CertOption) error {
	if strings.EqualFold(strings.TrimSpace(name), "ca") {
		return fmt.Errorf("name %q is reserved for CA material", name)
	}

	bundlePath, err := paths.MtlsBundlePath(name)
	if err != nil {
		return err
	}
	return makeCert(bundlePath, organization, commonName, domains,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, opts...)
}

// MakeClientCert issues a named client certificate signed by the local CA.
// The certificate is valid until 2100 unless WithLifetime says otherwise.
func MakeClientCert(name, organization, commonName string, domains []string, opts ...CertOption) error {
	if strings.EqualFold(strings.TrimSpace(name), "ca") {
		return fmt.Errorf("name %q is reserved for CA material", name)
	}

	bundlePath, err := paths.MtlsBundlePath(name)
	if err != nil {
		return err
	}
	return makeCert(bundlePath, organization, commonName, domains,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, opts...)
}
