package config

import (
	"errors"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"

	"pkg.para.party/certdx/pkg/domain"
)

func TestACMEConfigValidateEmptyAllowedDomains(t *testing.T) {
	c := &ACMEConfig{}
	err := c.Validate()
	if err == nil {
		t.Fatal("expected error on empty AllowedDomains")
	}
	if !strings.Contains(err.Error(), "AllowedDomains is empty") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestACMEConfigValidateMockSkipsChallenge(t *testing.T) {
	c := &ACMEConfig{
		Provider:       "mock",
		AllowedDomains: []string{"example.com"},
		// ChallengeType deliberately left empty — mock should skip the
		// challenge-type check.
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("mock provider with empty challenge type should validate: %v", err)
	}
}

func TestACMEConfigValidateMissingChallengeType(t *testing.T) {
	c := &ACMEConfig{
		Provider:       "r3test",
		AllowedDomains: []string{"example.com"},
	}
	err := c.Validate()
	if err == nil {
		t.Fatal("expected error on missing challenge type for non-mock provider")
	}
	if !strings.Contains(err.Error(), "challenge type is empty") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestClientCertificateValidateRequiresFields(t *testing.T) {
	options := makeValidatingConfiguration()

	fileAction := []UpdateActionConfig{&FileAction{SavePath: "/tmp"}}

	cases := []struct {
		name string
		c    ClientCertificate
	}{
		{"no domains", ClientCertificate{Name: "x", Actions: fileAction}},
		{"no name", ClientCertificate{Domains: []string{"example.com"}, Actions: fileAction}},
		{"no update action", ClientCertificate{Name: "x", Domains: []string{"example.com"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.c.Validate(options); err == nil {
				t.Fatalf("expected validation error for %+v", tc.c)
			}
		})
	}
}

func TestClientCertificateAcceptEmptyUpdateActions(t *testing.T) {
	options := makeValidatingConfiguration()
	WithAcceptEmptyUpdateActions(true)(options)

	c := &ClientCertificate{Name: "x", Domains: []string{"example.com"}}
	if err := c.Validate(options); err != nil {
		t.Fatalf("expected validation OK with no update action when option set: %v", err)
	}
}

func TestClientCertificateFileAction(t *testing.T) {
	c := &ClientCertificate{
		Name: "site",
		Actions: []UpdateActionConfig{
			&KubernetesAction{Profile: "cluster-a"},
			&FileAction{SavePath: "/var/lib/certs"},
		},
	}
	got, ok := c.FileAction()
	if !ok {
		t.Fatal("expected a file action")
	}
	if got.SavePath != "/var/lib/certs" {
		t.Fatalf("file action: got %+v", got)
	}

	none := &ClientCertificate{Name: "site", Actions: []UpdateActionConfig{&KubernetesAction{}}}
	if _, ok := none.FileAction(); ok {
		t.Fatal("expected no file action")
	}
}

func TestDnsProviderValidateCloudflareGlobal(t *testing.T) {
	p := &DnsProvider{Type: DnsProviderTypeCloudflare, Email: "a@b.com", APIKey: "key"}
	if err := p.Validate(); err != nil {
		t.Fatalf("valid cloudflare global: %v", err)
	}
}

func TestDnsProviderValidateCloudflareZone(t *testing.T) {
	p := &DnsProvider{Type: DnsProviderTypeCloudflare, AuthToken: "tok", ZoneToken: "zone"}
	if err := p.Validate(); err != nil {
		t.Fatalf("valid cloudflare zone: %v", err)
	}
}

func TestDnsProviderValidateCloudflareEmpty(t *testing.T) {
	p := &DnsProvider{Type: DnsProviderTypeCloudflare}
	err := p.Validate()
	if err == nil {
		t.Fatal("expected error on empty cloudflare credentials")
	}
	if !strings.Contains(err.Error(), "Cloudflare") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestDnsProviderValidateTencentCloudValid(t *testing.T) {
	p := &DnsProvider{Type: DnsProviderTypeTencentCloud, SecretID: "id", SecretKey: "key"}
	if err := p.Validate(); err != nil {
		t.Fatalf("valid tencentcloud: %v", err)
	}
}

func TestDnsProviderValidateTencentCloudEmpty(t *testing.T) {
	p := &DnsProvider{Type: DnsProviderTypeTencentCloud}
	err := p.Validate()
	if err == nil {
		t.Fatal("expected error on empty tencentcloud credentials")
	}
	if !strings.Contains(err.Error(), "TencentCloud") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestDnsProviderAliDNSTOML(t *testing.T) {
	var c ServerConfig
	err := toml.Unmarshal([]byte(`
[DnsProvider]
type = "alidns"
accessKeyId = "test-id"
accessKeySecret = "test-secret"
securityToken = "test-token"
ramRole = ""
`), &c)
	if err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	if c.DnsProvider == nil || c.DnsProvider.Type != DnsProviderTypeAliDNS ||
		c.DnsProvider.AccessKeyID != "test-id" || c.DnsProvider.AccessKeySecret != "test-secret" ||
		c.DnsProvider.SecurityToken != "test-token" || c.DnsProvider.RAMRole != "" {
		t.Fatal("AliDNS credentials were not decoded")
	}
	if err := c.DnsProvider.Validate(); err != nil {
		t.Fatalf("valid AliDNS config: %v", err)
	}
}

func TestDnsProviderValidateAliDNSMissingCredentials(t *testing.T) {
	for _, p := range []DnsProvider{
		{Type: DnsProviderTypeAliDNS},
		{Type: DnsProviderTypeAliDNS, AccessKeyID: "test-id"},
		{Type: DnsProviderTypeAliDNS, AccessKeySecret: "test-secret"},
	} {
		if err := p.Validate(); err == nil {
			t.Fatal("expected error for missing AliDNS credentials")
		}
	}
}

func TestDnsProviderValidateAliDNSRAMRole(t *testing.T) {
	if err := (&DnsProvider{Type: DnsProviderTypeAliDNS, RAMRole: "certdx-ecs-role"}).Validate(); err != nil {
		t.Fatalf("RAM role should replace static credentials: %v", err)
	}
}

func TestDnsProviderAliESATOML(t *testing.T) {
	var cfg ServerConfig
	err := toml.Unmarshal([]byte(`
[DnsProvider]
type = "aliesa"
accessKeyId = "test-id"
accessKeySecret = "test-secret"
securityToken = "test-token"
regionId = "ap-southeast-1"
`), &cfg)
	if err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	if cfg.DnsProvider == nil || cfg.DnsProvider.Type != DnsProviderTypeAliESA ||
		cfg.DnsProvider.AccessKeyID != "test-id" || cfg.DnsProvider.AccessKeySecret != "test-secret" ||
		cfg.DnsProvider.SecurityToken != "test-token" || cfg.DnsProvider.RegionID != "ap-southeast-1" {
		t.Fatal("AliESA configuration was not decoded")
	}
	if err := cfg.DnsProvider.Validate(); err != nil {
		t.Fatalf("valid AliESA config: %v", err)
	}
}

func TestDnsProviderValidateAliESA(t *testing.T) {
	cases := []struct {
		name     string
		provider DnsProvider
		wantErr  bool
	}{
		{name: "access keys", provider: DnsProvider{AccessKeyID: "id", AccessKeySecret: "secret"}},
		{name: "temporary credentials", provider: DnsProvider{AccessKeyID: "id", AccessKeySecret: "secret", SecurityToken: "token"}},
		{name: "RAM role", provider: DnsProvider{RAMRole: "role"}},
		{name: "missing credentials", wantErr: true},
		{name: "missing secret", provider: DnsProvider{AccessKeyID: "id"}, wantErr: true},
		{name: "missing key", provider: DnsProvider{AccessKeySecret: "secret"}, wantErr: true},
		{name: "role with keys", provider: DnsProvider{RAMRole: "role", AccessKeyID: "id", AccessKeySecret: "secret"}, wantErr: true},
		{name: "role with partial keys", provider: DnsProvider{RAMRole: "role", AccessKeyID: "id"}, wantErr: true},
		{name: "role with token", provider: DnsProvider{RAMRole: "role", SecurityToken: "token"}, wantErr: true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			testCase.provider.Type = DnsProviderTypeAliESA
			err := testCase.provider.Validate()
			if (err != nil) != testCase.wantErr {
				t.Fatalf("Validate() = %v, wantErr %v", err, testCase.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), "DnsProvider AliESA:") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestDnsProviderValidateDNSTimeout(t *testing.T) {
	base := DnsProvider{Type: DnsProviderTypeCloudflare, Email: "a@b.com", APIKey: "key"}

	for _, valid := range []string{"", "30s", "1m30s"} {
		p := base
		p.DNSTimeout = valid
		if err := p.Validate(); err != nil {
			t.Fatalf("valid dnsTimeout %q: %v", valid, err)
		}
	}

	for _, invalid := range []string{"30", "abc", "0s", "-5s"} {
		p := base
		p.DNSTimeout = invalid
		err := p.Validate()
		if err == nil {
			t.Fatalf("expected error on dnsTimeout %q", invalid)
		}
		if !strings.Contains(err.Error(), "dnsTimeout") {
			t.Fatalf("error wording drifted: %v", err)
		}
	}
}

func TestDnsProviderConservativeDNSCheckTOMLKey(t *testing.T) {
	var c ServerConfig
	err := toml.Unmarshal([]byte(`
[DnsProvider]
conservativeDnsCheck = true
`), &c)
	if err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	if c.DnsProvider == nil {
		t.Fatal("DnsProvider was not decoded")
	}
	if !c.DnsProvider.ConservativeDNSCheck {
		t.Fatal("conservativeDnsCheck did not enable ConservativeDNSCheck")
	}
}

func TestDnsProviderValidateUnknownType(t *testing.T) {
	p := &DnsProvider{Type: "route53"}
	err := p.Validate()
	if err == nil {
		t.Fatal("expected error on unknown dns provider type")
	}
	if !strings.Contains(err.Error(), "unknown DnsProvider") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestHttpProviderValidateS3Nil(t *testing.T) {
	p := &HttpProvider{Type: HttpProviderTypeS3, S3: nil}
	err := p.Validate()
	if err == nil {
		t.Fatal("expected error on nil S3 config")
	}
	if !strings.Contains(err.Error(), "empty S3") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestHttpProviderValidateS3Valid(t *testing.T) {
	p := &HttpProvider{Type: HttpProviderTypeS3, S3: &S3Client{
		Bucket: "b", URL: "https://s3.example.com", AccessKeyId: "id", AccessKeySecret: "secret",
	}}
	if err := p.Validate(); err != nil {
		t.Fatalf("valid s3 provider: %v", err)
	}
}

func TestHttpProviderValidateS3MissingFields(t *testing.T) {
	p := &HttpProvider{Type: HttpProviderTypeS3, S3: &S3Client{Bucket: "b"}}
	if err := p.Validate(); err == nil {
		t.Fatal("expected error on incomplete S3 config")
	}
}

func TestDnsProviderValidateNameservers(t *testing.T) {
	base := DnsProvider{Type: DnsProviderTypeCloudflare, Email: "a@b.com", APIKey: "key"}
	for _, ns := range []string{"8.8.8.8", "8.8.8.8:53", "dns.example.com:5353", "2001:db8::1", "[2001:db8::1]:53"} {
		p := base
		p.Nameservers = []string{ns}
		if err := p.Validate(); err != nil {
			t.Errorf("%q: %v", ns, err)
		}
	}
	for _, ns := range []string{"", "udp://8.8.8.8", "8.8.8.8:0", "8.8.8.8:dns", "dns example.com", "[::1]", "8.8.8.8:", ":53"} {
		p := base
		p.Nameservers = []string{ns}
		if err := p.Validate(); err == nil {
			t.Errorf("%q: expected error", ns)
		}
	}
}

func TestHttpProviderValidateUnknownType(t *testing.T) {
	p := &HttpProvider{Type: "gcs"}
	err := p.Validate()
	if err == nil {
		t.Fatal("expected error on unknown http provider type")
	}
	if !strings.Contains(err.Error(), "unknown HttpProvider") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestHttpServerConfigValidateDisabled(t *testing.T) {
	c := &HttpServerConfig{Enabled: false}
	if err := c.Validate(); err != nil {
		t.Fatalf("disabled http server should skip validation: %v", err)
	}
}

func TestHttpServerConfigValidateAPIPathAutoPrefix(t *testing.T) {
	c := &HttpServerConfig{Enabled: true, APIPath: "api/cert", AuthMethod: HTTP_AUTH_TOKEN}
	if err := c.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if c.APIPath != "/api/cert" {
		t.Errorf("APIPath not prefixed: got %s want /api/cert", c.APIPath)
	}
}

func TestHttpServerConfigValidateSecureNoNames(t *testing.T) {
	c := &HttpServerConfig{Enabled: true, APIPath: "/", Secure: true, Names: nil}
	err := c.Validate()
	if err == nil {
		t.Fatal("expected error on secure http server with no names")
	}
	if !strings.Contains(err.Error(), "no name") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestHttpServerConfigValidateAuthMethod(t *testing.T) {
	for _, method := range []string{"", "mTLS", "none"} {
		c := &HttpServerConfig{Enabled: true, APIPath: "/", AuthMethod: method}
		if err := c.Validate(); err == nil {
			t.Fatalf("authMethod %q: expected error", method)
		}
	}
	for _, method := range []string{HTTP_AUTH_TOKEN, HTTP_AUTH_MTLS} {
		c := &HttpServerConfig{Enabled: true, APIPath: "/", AuthMethod: method}
		if err := c.Validate(); err != nil {
			t.Fatalf("authMethod %q: %v", method, err)
		}
	}
}

func TestGRPCServerConfigValidateDisabled(t *testing.T) {
	c := &GRPCServerConfig{Enabled: false}
	if err := c.Validate(); err != nil {
		t.Fatalf("disabled grpc server should skip validation: %v", err)
	}
}

func TestServerConfigParseDurationInvalidCertLifeTime(t *testing.T) {
	c := &ServerConfig{}
	c.SetDefault()
	c.ACME.CertLifeTime = "bad"
	err := c.parseDuration()
	if err == nil {
		t.Fatal("expected error on invalid CertLifeTime")
	}
	if !strings.Contains(err.Error(), "CertLifeTime") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestServerConfigParseDurationInvalidRenewTimeLeft(t *testing.T) {
	c := &ServerConfig{}
	c.SetDefault()
	c.ACME.CertLifeTime = "168h"
	c.ACME.RenewTimeLeft = "bad"
	err := c.parseDuration()
	if err == nil {
		t.Fatal("expected error on invalid RenewTimeLeft")
	}
	if !strings.Contains(err.Error(), "RenewTimeLeft") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestServerConfigParseDurationRejectsNonPositive(t *testing.T) {
	for _, tc := range []struct{ life, left string }{{"0s", "24h"}, {"168h", "-1h"}} {
		c := &ServerConfig{}
		c.SetDefault()
		c.ACME.CertLifeTime, c.ACME.RenewTimeLeft = tc.life, tc.left
		if err := c.parseDuration(); err == nil || !strings.Contains(err.Error(), "must be positive") {
			t.Fatalf("%s/%s: err = %v", tc.life, tc.left, err)
		}
	}
}

func TestServerConfigParseDurationLifetimeCap(t *testing.T) {
	c := &ServerConfig{}
	c.SetDefault()
	c.ACME.Provider = "r3"
	c.ACME.CertLifeTime, c.ACME.RenewTimeLeft = "1440h", "720h" // 60d + 30d
	if err := c.parseDuration(); err != nil {
		t.Fatalf("90 days should be accepted: %v", err)
	}
	c.ACME.CertLifeTime = "1441h"
	if err := c.parseDuration(); err == nil {
		t.Fatal("expected error over 90 days")
	}
	c.ACME.Provider = "mock"
	if err := c.parseDuration(); err != nil {
		t.Fatalf("the mock provider is not capped: %v", err)
	}
}

func TestServerConfigParseDurationRenewTimeLeftBelowLifetime(t *testing.T) {
	c := &ServerConfig{}
	c.SetDefault()
	c.ACME.CertLifeTime, c.ACME.RenewTimeLeft = "24h", "24h"
	if err := c.parseDuration(); err == nil || !strings.Contains(err.Error(), "must be shorter") {
		t.Fatalf("err = %v", err)
	}
}

func TestServerConfigParseDurationMinimums(t *testing.T) {
	for _, tc := range []struct{ life, left string }{{"47h", "4h"}, {"48h", "3h"}} {
		c := &ServerConfig{}
		c.SetDefault()
		c.ACME.Provider = "r3"
		c.ACME.CertLifeTime, c.ACME.RenewTimeLeft = tc.life, tc.left
		if err := c.parseDuration(); err == nil || !strings.Contains(err.Error(), "must be at least") {
			t.Fatalf("%s/%s: err = %v", tc.life, tc.left, err)
		}
		c.ACME.Provider = "mock"
		if err := c.parseDuration(); err != nil {
			t.Fatalf("%s/%s: the mock provider has no minimum: %v", tc.life, tc.left, err)
		}
	}

	c := &ServerConfig{}
	c.SetDefault()
	c.ACME.Provider = "r3"
	c.ACME.CertLifeTime, c.ACME.RenewTimeLeft = "48h", "4h"
	if err := c.parseDuration(); err != nil {
		t.Fatalf("minimums should be accepted: %v", err)
	}
}

func TestACMEConfigValidateUnsupportedChallengeType(t *testing.T) {
	c := &ACMEConfig{
		Provider:       "r3test",
		AllowedDomains: []string{"example.com"},
		ChallengeType:  "tls-alpn",
	}
	err := c.Validate()
	if err == nil {
		t.Fatal("expected error on unsupported challenge type")
	}
	if !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("error wording drifted: %v", err)
	}
}

func TestServerConfigSetDefault(t *testing.T) {
	c := &ServerConfig{}
	c.SetDefault()

	if c.ACME.ChallengeType != "dns" {
		t.Errorf("default challengeType: got %s want dns", c.ACME.ChallengeType)
	}
	if !c.HttpServer.Enabled == true {
		// disabled by default
	}
	if c.HttpServer.Listen != ":10001" {
		t.Errorf("default http listen: got %s want :10001", c.HttpServer.Listen)
	}
	if c.HttpServer.AuthMethod != HTTP_AUTH_TOKEN {
		t.Errorf("default http authMethod: got %s want %s", c.HttpServer.AuthMethod, HTTP_AUTH_TOKEN)
	}
	if c.GRPCSDSServer.Listen != ":10002" {
		t.Errorf("default grpc listen: got %s want :10002", c.GRPCSDSServer.Listen)
	}
}

func TestServerConfigRequiresServerMode(t *testing.T) {
	c := &ServerConfig{}
	c.SetDefault()
	c.ACME.Provider = "mock"
	c.ACME.AllowedDomains = []string{"example.com"}

	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "no server mode enabled") {
		t.Fatalf("Validate error = %v, want no-server-mode validation", err)
	}
}

func TestDnsProviderValidateAliDNSRejectsRAMRoleWithKeys(t *testing.T) {
	for _, p := range []DnsProvider{
		{Type: DnsProviderTypeAliDNS, RAMRole: "role", AccessKeyID: "id", AccessKeySecret: "secret"},
		{Type: DnsProviderTypeAliDNS, RAMRole: "role", AccessKeyID: "id"},
		{Type: DnsProviderTypeAliDNS, RAMRole: "role", SecurityToken: "token"},
	} {
		if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "not both") {
			t.Fatalf("Validate(%+v) = %v, want the combination rejected", p, err)
		}
	}
}

func TestACMEConfigValidateRejectsInvalidAllowedDomain(t *testing.T) {
	// Checked before the mock early return: the allow-list gates every
	// request whatever the provider.
	c := &ACMEConfig{Provider: "mock", AllowedDomains: []string{"example.com", "bad domain.com"}}
	if err := c.Validate(); !errors.Is(err, domain.ErrInvalidName) {
		t.Fatalf("err = %v, want ErrInvalidName", err)
	}
}

func TestHttpServerConfigValidateRejectsInvalidNames(t *testing.T) {
	c := &HttpServerConfig{Enabled: true, APIPath: "/", Secure: true, AuthMethod: HTTP_AUTH_TOKEN,
		Names: []string{"certdx.example.com", "a..example.com"}}
	if err := c.Validate(); !errors.Is(err, domain.ErrInvalidName) {
		t.Fatalf("err = %v, want ErrInvalidName", err)
	}
}

func TestACMEConfigKeyType(t *testing.T) {
	var s ServerConfig
	s.SetDefault()
	if s.ACME.KeyType != KeyTypeP384 {
		t.Fatalf("default keyType = %q, want %q", s.ACME.KeyType, KeyTypeP384)
	}

	for in, want := range map[ACMEKeyType]ACMEKeyType{"": KeyTypeP384, "p384": KeyTypeP384, "p256": KeyTypeP256} {
		c := &ACMEConfig{Provider: "mock", AllowedDomains: []string{"example.com"}, KeyType: in}
		if err := c.Validate(); err != nil {
			t.Fatalf("keyType %q: %v", in, err)
		}
		if c.KeyType != want {
			t.Errorf("keyType %q validated to %q, want %q", in, c.KeyType, want)
		}
	}

	for _, in := range []string{"P384", "ec384", "rsa2048", "p521"} {
		c := &ACMEConfig{Provider: "mock", AllowedDomains: []string{"example.com"}, KeyType: ACMEKeyType(in)}
		err := c.Validate()
		if err == nil {
			t.Fatalf("keyType %q accepted", in)
		}
		if want := `ACME keyType "` + in + `" not supported, use "p384" or "p256"`; err.Error() != want {
			t.Errorf("error = %q, want %q", err, want)
		}
	}
}

func TestACMEConfigKeyTypeFromTOML(t *testing.T) {
	var s ServerConfig
	s.SetDefault()
	if _, err := toml.Decode("[ACME]\nkeyType = \"p256\"\n", &s); err != nil {
		t.Fatal(err)
	}
	if s.ACME.KeyType != KeyTypeP256 {
		t.Fatalf("keyType = %q, want %q", s.ACME.KeyType, KeyTypeP256)
	}
}

// The TOML contract: omitted keyType means p384; any value present in the
// file, "" included, must be p384 or p256.
func TestACMEConfigKeyTypeOmittedVsEmptyInTOML(t *testing.T) {
	const base = "[ACME]\nprovider = \"mock\"\nallowedDomains = [\"example.com\"]\n"

	var omitted ServerConfig
	omitted.SetDefault()
	omitted.ACME.KeyType = "" // as if SetDefault had not run: still p384
	if _, err := toml.Decode(base, &omitted); err != nil {
		t.Fatalf("omitted keyType: %v", err)
	}
	if err := omitted.ACME.Validate(); err != nil {
		t.Fatalf("omitted keyType: %v", err)
	}
	if omitted.ACME.KeyType != KeyTypeP384 {
		t.Fatalf("omitted keyType = %q, want %q", omitted.ACME.KeyType, KeyTypeP384)
	}

	for _, in := range []string{`""`, `"P256"`, `"rsa2048"`} {
		var s ServerConfig
		s.SetDefault()
		_, err := toml.Decode(base+"keyType = "+in+"\n", &s)
		want := `ACME keyType ` + in + ` not supported, use "p384" or "p256"`
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("keyType = %s: err = %v, want it to contain %q", in, err, want)
		}
	}
}

func TestACMEConfigMaxConcurrentOrders(t *testing.T) {
	for _, tc := range []struct {
		in, want int
		wantErr  bool
	}{
		{0, DefaultMaxConcurrentOrders, false},
		{1, 1, false},
		{32, 32, false},
		{-1, 0, true},
	} {
		c := &ACMEConfig{Provider: "mock", AllowedDomains: []string{"example.com"}, MaxConcurrentOrders: tc.in}
		err := c.Validate()
		if tc.wantErr {
			if err == nil || !strings.Contains(err.Error(), "maxConcurrentOrders must not be negative") {
				t.Fatalf("maxConcurrentOrders=%d: err = %v, want negative error", tc.in, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("maxConcurrentOrders=%d: %v", tc.in, err)
		}
		if c.MaxConcurrentOrders != tc.want {
			t.Fatalf("maxConcurrentOrders=%d: got %d, want %d", tc.in, c.MaxConcurrentOrders, tc.want)
		}
	}
}

func TestACMEConfigMaxConcurrentOrdersFromTOML(t *testing.T) {
	var cfg ServerConfig
	cfg.SetDefault()
	if cfg.ACME.MaxConcurrentOrders != DefaultMaxConcurrentOrders {
		t.Fatalf("default = %d, want %d", cfg.ACME.MaxConcurrentOrders, DefaultMaxConcurrentOrders)
	}
	if _, err := toml.Decode("[ACME]\nmaxConcurrentOrders = 3\n", &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.ACME.MaxConcurrentOrders != 3 {
		t.Fatalf("decoded = %d, want 3", cfg.ACME.MaxConcurrentOrders)
	}
}

func TestACMEConfigPackBudget(t *testing.T) {
	c := &ACMEConfig{Provider: "mock", AllowedDomains: []string{"example.com"}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.MaxCertPacks != DefaultMaxCertPacks || c.NewPacksPerHour != DefaultNewPacksPerHour {
		t.Fatalf("defaults = %d, %d; want %d, %d", c.MaxCertPacks, c.NewPacksPerHour, DefaultMaxCertPacks, DefaultNewPacksPerHour)
	}
	c = &ACMEConfig{Provider: "mock", AllowedDomains: []string{"example.com"}, MaxCertPacks: 5, NewPacksPerHour: 7}
	if err := c.Validate(); err != nil || c.MaxCertPacks != 5 || c.NewPacksPerHour != 7 {
		t.Fatalf("explicit values: %v, %d, %d", err, c.MaxCertPacks, c.NewPacksPerHour)
	}
	for _, tc := range []struct {
		c    ACMEConfig
		want string
	}{
		{ACMEConfig{MaxCertPacks: -1}, "ACME maxCertPacks must not be negative, got -1"},
		{ACMEConfig{NewPacksPerHour: -2}, "ACME newPacksPerHour must not be negative, got -2"},
	} {
		tc.c.Provider, tc.c.AllowedDomains = "mock", []string{"example.com"}
		if err := tc.c.Validate(); err == nil || err.Error() != tc.want {
			t.Fatalf("err = %v, want %q", err, tc.want)
		}
	}

	var cfg ServerConfig
	cfg.SetDefault()
	if _, err := toml.Decode("[ACME]\nmaxCertPacks = 20\nnewPacksPerHour = 4\n", &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.ACME.MaxCertPacks != 20 || cfg.ACME.NewPacksPerHour != 4 {
		t.Fatalf("decoded %d, %d", cfg.ACME.MaxCertPacks, cfg.ACME.NewPacksPerHour)
	}
}
