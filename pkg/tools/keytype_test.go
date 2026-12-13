package tools

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"testing"
	"time"

	"pkg.para.party/certdx/pkg/mtls"
	"pkg.para.party/certdx/pkg/paths"
)

func curveOf(t *testing.T, c *x509.Certificate) elliptic.Curve {
	t.Helper()
	pub, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("%s: key is %T, want ECDSA", c.Subject.CommonName, c.PublicKey)
	}
	return pub.Curve
}

func curveFor(keyType string) elliptic.Curve {
	if keyType == KeyTypeP256 {
		return elliptic.P256()
	}
	return elliptic.P384()
}

func sigFor(caKeyType string) x509.SignatureAlgorithm {
	if caKeyType == KeyTypeP256 {
		return x509.ECDSAWithSHA256
	}
	return x509.ECDSAWithSHA384
}

func TestDefaultKeysAreP384WithSHA384(t *testing.T) {
	withDataDir(t)
	if err := MakeCA("org", "cn"); err != nil {
		t.Fatal(err)
	}
	if err := MakeServerCert("server", "org", "cn", []string{"localhost"}); err != nil {
		t.Fatal(err)
	}
	if err := MakeClientCert("client", "org", "cn", nil); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"ca", "server", "client"} {
		path, _ := paths.MtlsBundlePath(name)
		if name == "ca" {
			path, _ = paths.MtlsCAPath()
		}
		c := firstCertInBundle(t, path)
		if got := curveOf(t, c); got != elliptic.P384() {
			t.Errorf("%s key curve = %s, want P-384", name, got.Params().Name)
		}
		if c.SignatureAlgorithm != x509.ECDSAWithSHA384 {
			t.Errorf("%s signature = %s, want ECDSA-SHA384", name, c.SignatureAlgorithm)
		}
	}
}

func TestWithKeyTypeRejectsUnknown(t *testing.T) {
	withDataDir(t)
	err := MakeCA("org", "cn", WithKeyType("rsa2048"))
	if err == nil {
		t.Fatal("MakeCA accepted key type rsa2048")
	}
	if want := `key type "rsa2048" not supported, use "p384" or "p256"`; err.Error() != want {
		t.Fatalf("error = %q, want %q", err, want)
	}
	caPath, _ := paths.MtlsCAPath()
	if paths.FileExists(caPath) {
		t.Fatal("a CA was written despite the error")
	}
}

// handshake runs a TLS 1.3 mutual-auth handshake between the two configs
// and returns what each side saw.
func handshake(t *testing.T, serverConf, clientConf *tls.Config) (srv, cli tls.ConnectionState) {
	t.Helper()
	sConn, cConn := net.Pipe()
	defer sConn.Close()
	defer cConn.Close()
	deadline := time.Now().Add(10 * time.Second)
	sConn.SetDeadline(deadline)
	cConn.SetDeadline(deadline)

	s := tls.Server(sConn, serverConf)
	c := tls.Client(cConn, clientConf)
	errs := make(chan error, 1)
	go func() { errs <- s.Handshake() }()
	if err := c.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-errs; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	return s.ConnectionState(), c.ConnectionState()
}

// Every mix of P-256 and P-384 across the CA, the server and the client
// must keep working during the migration: an existing P-256 CA signs new
// P-384 leaves, and peers on either curve trust each other through it.
func TestMixedCurveMTLSHandshakes(t *testing.T) {
	keyTypes := []string{KeyTypeP256, KeyTypeP384}
	for _, caKT := range keyTypes {
		for _, srvKT := range keyTypes {
			for _, cliKT := range keyTypes {
				t.Run(fmt.Sprintf("ca=%s/server=%s/client=%s", caKT, srvKT, cliKT), func(t *testing.T) {
					withDataDir(t)
					if err := MakeCA("org", "ca", WithKeyType(caKT)); err != nil {
						t.Fatal(err)
					}
					if err := MakeServerCert("server", "org", "server", []string{"localhost"}, WithKeyType(srvKT)); err != nil {
						t.Fatal(err)
					}
					if err := MakeClientCert("client", "org", "client", nil, WithKeyType(cliKT)); err != nil {
						t.Fatal(err)
					}

					srvPath, _ := paths.MtlsBundlePath("server")
					cliPath, _ := paths.MtlsBundlePath("client")
					for path, kt := range map[string]string{srvPath: srvKT, cliPath: cliKT} {
						leaf := firstCertInBundle(t, path)
						if got := curveOf(t, leaf); got != curveFor(kt) {
							t.Fatalf("%s key curve = %s, want %s", path, got.Params().Name, curveFor(kt).Params().Name)
						}
						if leaf.SignatureAlgorithm != sigFor(caKT) {
							t.Fatalf("%s signature = %s, want %s (follows the CA key)", path, leaf.SignatureAlgorithm, sigFor(caKT))
						}
					}

					serverConf, err := mtls.LoadServer(srvPath)
					if err != nil {
						t.Fatal(err)
					}
					clientConf, err := mtls.LoadClient(cliPath)
					if err != nil {
						t.Fatal(err)
					}
					clientConf.ServerName = "localhost"

					srv, cli := handshake(t, serverConf, clientConf)
					if cli.Version != tls.VersionTLS13 {
						t.Fatalf("negotiated %s, want TLS 1.3", tls.VersionName(cli.Version))
					}
					if got := curveOf(t, cli.PeerCertificates[0]); got != curveFor(srvKT) {
						t.Fatalf("client saw server key %s, want %s", got.Params().Name, curveFor(srvKT).Params().Name)
					}
					if got := curveOf(t, srv.PeerCertificates[0]); got != curveFor(cliKT) {
						t.Fatalf("server saw client key %s, want %s", got.Params().Name, curveFor(cliKT).Params().Name)
					}
				})
			}
		}
	}
}
