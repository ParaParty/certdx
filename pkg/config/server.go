package config

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"pkg.para.party/certdx/pkg/acme/acmeproviders"
	"pkg.para.party/certdx/pkg/domain"
	"pkg.para.party/certdx/pkg/paths"
)

type ServerConfig struct {
	ACME ACMEConfig `toml:"ACME" json:"acme,omitempty"`

	GoogleCloudCredential GoogleCloudCredential `toml:"GoogleCloudCredential" json:"google_cloud_credential,omitempty"`

	DnsProvider  *DnsProvider  `toml:"DnsProvider" json:"dns_provider,omitempty"`
	HttpProvider *HttpProvider `toml:"HttpProvider" json:"http_provider,omitempty"`

	MTLS          MTLSConfig       `toml:"MTLS" json:"mtls,omitempty"`
	HttpServer    HttpServerConfig `toml:"HttpServer" json:"http_server,omitempty"`
	GRPCSDSServer GRPCServerConfig `toml:"gRPCSDSServer" json:"grpc_sds_server,omitempty"`
}

func (c *ServerConfig) Validate() error {
	var ret []error

	if err := c.ACME.Validate(); err != nil {
		ret = append(ret, err)
	}

	// The mock provider is hermetic and does not require any DNS/HTTP
	// challenge provider configuration.
	if !acmeproviders.IsMock(c.ACME.Provider) {
		switch c.ACME.ChallengeType {
		case ChallengeTypeDns01:
			if c.DnsProvider != nil {
				if err := c.DnsProvider.Validate(); err != nil {
					ret = append(ret, err)
				}
			} else {
				ret = append(ret, fmt.Errorf("no dns provider"))
			}
		case ChallengeTypeHttp01:
			if c.HttpProvider != nil {
				if err := c.HttpProvider.Validate(); err != nil {
					ret = append(ret, err)
				}
			} else {
				ret = append(ret, fmt.Errorf("no http provider"))
			}
		default:
		}
	}

	if err := c.parseDuration(); err != nil {
		ret = append(ret, err)
	}

	if err := c.HttpServer.Validate(); err != nil {
		ret = append(ret, err)
	}

	if err := c.GRPCSDSServer.Validate(); err != nil {
		ret = append(ret, err)
	}

	if !c.HttpServer.Enabled && !c.GRPCSDSServer.Enabled {
		ret = append(ret, fmt.Errorf("no server mode enabled"))
	}

	if c.needsMTLS() {
		if err := c.MTLS.Validate(); err != nil {
			ret = append(ret, err)
		}
	}

	return errors.Join(ret...)
}

func (c *ServerConfig) parseDuration() error {
	var err error
	c.ACME.CertLifeTimeDuration, err = time.ParseDuration(c.ACME.CertLifeTime)
	if err != nil {
		return fmt.Errorf("can not parse CertLifeTime: %w", err)
	}
	if c.ACME.CertLifeTimeDuration <= 0 {
		return fmt.Errorf("CertLifeTime must be positive, got %q", c.ACME.CertLifeTime)
	}

	c.ACME.RenewTimeLeftDuration, err = time.ParseDuration(c.ACME.RenewTimeLeft)
	if err != nil {
		return fmt.Errorf("can not parse RenewTimeLeft: %w", err)
	}
	if c.ACME.RenewTimeLeftDuration <= 0 {
		return fmt.Errorf("RenewTimeLeft must be positive, got %q", c.ACME.RenewTimeLeft)
	}

	if c.ACME.RenewTimeLeftDuration >= c.ACME.CertLifeTimeDuration {
		return fmt.Errorf("RenewTimeLeft (%s) must be shorter than CertLifeTime (%s)", c.ACME.RenewTimeLeft, c.ACME.CertLifeTime)
	}

	// The mock provider issues in-process, so tests may use short lifetimes.
	if acmeproviders.IsMock(c.ACME.Provider) {
		return nil
	}
	// Bounds how often a domain set is ordered while healthy and while failing.
	if c.ACME.CertLifeTimeDuration < minCertLifeTime {
		return fmt.Errorf("CertLifeTime (%s) must be at least %s", c.ACME.CertLifeTime, minCertLifeTime)
	}
	if c.ACME.RenewTimeLeftDuration < minRenewTimeLeft {
		return fmt.Errorf("RenewTimeLeft (%s) must be at least %s", c.ACME.RenewTimeLeft, minRenewTimeLeft)
	}
	// The issued cert must cover certLifeTime + renewTimeLeft from now.
	if total := c.ACME.CertLifeTimeDuration + c.ACME.RenewTimeLeftDuration; total > maxCertLifetime {
		return fmt.Errorf("CertLifeTime + RenewTimeLeft (%s) exceeds the CA certificate lifetime of %s", total, maxCertLifetime)
	}

	return nil
}

const (
	minCertLifeTime  = 48 * time.Hour
	minRenewTimeLeft = 4 * time.Hour
	// maxCertLifetime is the lifetime of certificates issued by the supported CAs.
	maxCertLifetime = 90 * 24 * time.Hour
)

type ACMEConfig struct {
	ChallengeType  string   `toml:"challengeType" json:"challenge_type,omitempty"`
	Email          string   `toml:"email" json:"email,omitempty"`
	Provider       string   `toml:"provider" json:"provider,omitempty"`
	CertLifeTime   string   `toml:"certLifeTime" json:"cert_life_time,omitempty"`
	RenewTimeLeft  string   `toml:"renewTimeLeft" json:"renew_time_left,omitempty"`
	AllowedDomains []string `toml:"allowedDomains" json:"allowed_domains,omitempty"`
	// KeyType is the key algorithm of certificates ordered from now on:
	// KeyTypeP384 (default) or KeyTypeP256. It does not touch cached
	// certificates or the ACME account key. Left unset by a Go caller it
	// validates to KeyTypeP384; set to "" in a config file it is an error.
	KeyType ACMEKeyType `toml:"keyType" json:"key_type,omitempty"`
	// MaxConcurrentOrders caps the ACME orders in flight at once across
	// all domain sets; further orders wait. 0 means
	// DefaultMaxConcurrentOrders.
	MaxConcurrentOrders int `toml:"maxConcurrentOrders" json:"max_concurrent_orders,omitempty"`
	// MaxCertPacks caps the cert packs (distinct domain sets) the server
	// holds. Every cached pack counts, but only a client asking for a new
	// one is refused. 0 means DefaultMaxCertPacks.
	MaxCertPacks int `toml:"maxCertPacks" json:"max_cert_packs,omitempty"`
	// NewPacksPerHour is the rate at which clients may add cert packs
	// (a token bucket holding up to this many). 0 means
	// DefaultNewPacksPerHour.
	NewPacksPerHour int `toml:"newPacksPerHour" json:"new_packs_per_hour,omitempty"`

	CertLifeTimeDuration  time.Duration `toml:"-" json:"-"`
	RenewTimeLeftDuration time.Duration `toml:"-" json:"-"`
}

// ACMEKeyType is the type of ACMEConfig.KeyType.
type ACMEKeyType string

// Certificate key types accepted by ACMEConfig.KeyType.
const (
	KeyTypeP384 ACMEKeyType = "p384"
	KeyTypeP256 ACMEKeyType = "p256"
)

func (k ACMEKeyType) check() error {
	switch k {
	case KeyTypeP384, KeyTypeP256:
		return nil
	}
	return fmt.Errorf("ACME keyType %q not supported, use %q or %q", string(k), KeyTypeP384, KeyTypeP256)
}

// UnmarshalText runs only for a value present in the config, so an
// explicit keyType = "" is rejected here while an omitted one keeps the
// default.
func (k *ACMEKeyType) UnmarshalText(b []byte) error {
	v := ACMEKeyType(b)
	if err := v.check(); err != nil {
		return err
	}
	*k = v
	return nil
}

// Defaults for the ACMEConfig limits; see the fields.
const (
	DefaultMaxConcurrentOrders = 8
	DefaultMaxCertPacks        = 1000
	DefaultNewPacksPerHour     = 60
)

func (c *ACMEConfig) Validate() error {
	if len(c.AllowedDomains) == 0 {
		return fmt.Errorf("AllowedDomains is empty")
	}
	for _, l := range []struct {
		name  string
		value *int
		def   int
	}{
		{"maxConcurrentOrders", &c.MaxConcurrentOrders, DefaultMaxConcurrentOrders},
		{"maxCertPacks", &c.MaxCertPacks, DefaultMaxCertPacks},
		{"newPacksPerHour", &c.NewPacksPerHour, DefaultNewPacksPerHour},
	} {
		switch {
		case *l.value < 0:
			return fmt.Errorf("ACME %s must not be negative, got %d", l.name, *l.value)
		case *l.value == 0:
			*l.value = l.def
		}
	}
	for _, d := range c.AllowedDomains {
		if err := domain.ValidateName(d); err != nil {
			return fmt.Errorf("AllowedDomains: %w", err)
		}
	}

	// Checked before the mock early return: the mock honours it too.
	// "" here is a Go caller that left the field unset; a config file
	// cannot produce it (see UnmarshalText).
	if c.KeyType == "" {
		c.KeyType = KeyTypeP384
	}
	if err := c.KeyType.check(); err != nil {
		return err
	}

	if acmeproviders.IsMock(c.Provider) {
		// Mock provider skips ACME-specific validation entirely.
		return nil
	}

	if c.ChallengeType == "" {
		return fmt.Errorf("challenge type is empty")
	}

	if c.ChallengeType != ChallengeTypeDns01 && c.ChallengeType != ChallengeTypeHttp01 {
		return fmt.Errorf("challenge type: %s not supported", c.ChallengeType)
	}

	if !acmeproviders.Supported(c.Provider) {
		return fmt.Errorf("ACME provider not supported: %s", c.Provider)
	}

	return nil
}

type GoogleCloudCredential map[string]string

type DnsProvider struct {
	Type                                  string `toml:"type" json:"type,omitempty"`
	DisableCompletePropagationRequirement bool   `toml:"disableCompletePropagationRequirement" json:"disable_complete_propagation_requirement,omitempty"`
	ConservativeDNSCheck                  bool   `toml:"conservativeDnsCheck" json:"conservative_dns_check,omitempty"`

	// DNS propagation check settings
	Nameservers []string `toml:"nameservers" json:"nameservers,omitempty"`
	DNSTimeout  string   `toml:"dnsTimeout" json:"dns_timeout,omitempty"`

	// cloudflare global
	Email  string `toml:"email" json:"email,omitempty"`
	APIKey string `toml:"apiKey" json:"api_key,omitempty"`

	// cloudflare zone
	AuthToken string `toml:"authToken" json:"auth_token,omitempty"`
	ZoneToken string `toml:"zoneToken" json:"zone_token,omitempty"`

	// tencentcloud
	SecretID  string `toml:"secretID" json:"secret_id,omitempty"`
	SecretKey string `toml:"secretKey" json:"secret_key,omitempty"`

	// alidns and aliesa
	AccessKeyID     string `toml:"accessKeyId" json:"access_key_id,omitempty"`
	AccessKeySecret string `toml:"accessKeySecret" json:"access_key_secret,omitempty"`
	SecurityToken   string `toml:"securityToken" json:"security_token,omitempty"`
	RAMRole         string `toml:"ramRole" json:"ram_role,omitempty"`
	RegionID        string `toml:"regionId" json:"region_id,omitempty"`
}

func (p *DnsProvider) Validate() error {
	if p.DNSTimeout != "" {
		timeout, err := time.ParseDuration(p.DNSTimeout)
		if err != nil {
			return fmt.Errorf("DnsProvider: invalid dnsTimeout %q: %w", p.DNSTimeout, err)
		}
		if timeout <= 0 {
			return fmt.Errorf("DnsProvider: dnsTimeout must be positive, got %q", p.DNSTimeout)
		}
	}
	for _, ns := range p.Nameservers {
		if err := validateNameserver(ns); err != nil {
			return fmt.Errorf("DnsProvider: nameserver %q: %w", ns, err)
		}
	}
	switch p.Type {
	case DnsProviderTypeCloudflare:
		if (p.Email == "" || p.APIKey == "") && (p.AuthToken == "" || p.ZoneToken == "") {
			return fmt.Errorf("DnsProvider Cloudflare: set email and apiKey, or authToken and zoneToken")
		}
	case DnsProviderTypeTencentCloud:
		if p.SecretID == "" || p.SecretKey == "" {
			return fmt.Errorf("DnsProvider TencentCloud: empty SecretID or SecretKey")
		}
	case DnsProviderTypeAliDNS, DnsProviderTypeAliESA:
		providerName := "AliDNS"
		if p.Type == DnsProviderTypeAliESA {
			providerName = "AliESA"
		}
		if p.RAMRole != "" {
			// lego prefers the role and would silently ignore the keys.
			if p.AccessKeyID != "" || p.AccessKeySecret != "" || p.SecurityToken != "" {
				return fmt.Errorf("DnsProvider %s: set either ramRole or access key credentials, not both", providerName)
			}
		} else if p.AccessKeyID == "" || p.AccessKeySecret == "" {
			return fmt.Errorf("DnsProvider %s: set accessKeyId and accessKeySecret, or ramRole", providerName)
		}
	default:
		return fmt.Errorf("unknown DnsProvider: %s", p.Type)
	}
	return nil
}

// validateNameserver accepts host or host:port, the forms lego understands;
// a bare IPv6 address counts as a host.
func validateNameserver(ns string) error {
	addr := ns
	if _, _, err := net.SplitHostPort(ns); err != nil {
		// lego appends the default port to an entry without one.
		addr = net.JoinHostPort(ns, "53")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || strings.ContainsAny(host, "[] \t/") {
		return fmt.Errorf("must be host or host:port")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid port %q", port)
	}
	return nil
}

type S3Client struct {
	Region          string `toml:"region" json:"region,omitempty"`
	Bucket          string `toml:"bucket" json:"bucket,omitempty"`
	PartitionID     string `toml:"partitionId" json:"partition_id,omitempty"`
	URL             string `toml:"url" json:"url,omitempty"`
	AccessKeyId     string `toml:"accessKeyId" json:"access_key_id,omitempty"`
	AccessKeySecret string `toml:"accessKeySecret" json:"access_key_secret,omitempty"`
	SessionToken    string `toml:"sessionToken" json:"session_token,omitempty"`
}

type HttpProvider struct {
	Type string `toml:"type" json:"type,omitempty"`

	S3    *S3Client `toml:"S3" json:"s3,omitempty"`
	Local *string   `toml:"local" json:"local,omitempty"`
}

func (p *HttpProvider) Validate() error {
	switch p.Type {
	case HttpProviderTypeS3:
		if p.S3 == nil {
			return fmt.Errorf("HttpProvider S3: empty S3")
		}
		if p.S3.Bucket == "" || p.S3.URL == "" || p.S3.AccessKeyId == "" || p.S3.AccessKeySecret == "" {
			return fmt.Errorf("HttpProvider S3: bucket, url, accessKeyId and accessKeySecret are required")
		}
	// case HttpProviderTypeLocal:
	// 	if p.Local == nil {
	// 		return fmt.Errorf("HttpProvider Local: empty Local")
	// 	}
	default:
		return fmt.Errorf("unknown HttpProvider: %s", p.Type)
	}
	return nil
}

type HttpServerConfig struct {
	Enabled    bool     `toml:"enabled" json:"enabled,omitempty"`
	Listen     string   `toml:"listen" json:"listen,omitempty"`
	APIPath    string   `toml:"apiPath" json:"api_path,omitempty"`
	AuthMethod string   `toml:"authMethod" json:"authMethod,omitempty"`
	Secure     bool     `toml:"secure" json:"secure,omitempty"`
	Names      []string `toml:"names" json:"names,omitempty"`
	Token      string   `toml:"token" json:"token,omitempty"`
}

func (c *HttpServerConfig) Validate() error {
	if !c.Enabled {
		return nil
	}

	if !strings.HasPrefix(c.APIPath, "/") {
		c.APIPath = fmt.Sprintf("/%s", c.APIPath)
	}

	if c.Secure && len(c.Names) == 0 {
		return fmt.Errorf("secure http server with no name")
	}
	if c.Secure {
		if err := domain.ValidateNames(c.Names); err != nil {
			return fmt.Errorf("HttpServer: names: %w", err)
		}
	}

	if c.AuthMethod != HTTP_AUTH_TOKEN && c.AuthMethod != HTTP_AUTH_MTLS {
		return fmt.Errorf("HttpServer: authMethod must be %q or %q, got %q", HTTP_AUTH_TOKEN, HTTP_AUTH_MTLS, c.AuthMethod)
	}

	return nil
}

// DefaultMaxPacksPerStream is the default GRPCServerConfig.MaxPacksPerStream.
const DefaultMaxPacksPerStream = 256

type GRPCServerConfig struct {
	Enabled bool   `toml:"enabled" json:"enabled,omitempty"`
	Listen  string `toml:"listen" json:"listen,omitempty"`
	// MaxPacksPerStream caps how many cert packs one SDS stream may
	// subscribe to over its lifetime; 0 means DefaultMaxPacksPerStream.
	MaxPacksPerStream int `toml:"maxPacksPerStream" json:"max_packs_per_stream,omitempty"`
}

func (c *GRPCServerConfig) Validate() error {
	if !c.Enabled {
		return nil
	}

	switch {
	case c.MaxPacksPerStream < 0:
		return fmt.Errorf("gRPCSDSServer: maxPacksPerStream must not be negative, got %d", c.MaxPacksPerStream)
	case c.MaxPacksPerStream == 0:
		c.MaxPacksPerStream = DefaultMaxPacksPerStream
	}

	return nil
}

type MTLSConfig struct {
	PEM string `toml:"pem" json:"pem,omitempty"`
}

func (c *MTLSConfig) Validate() error {
	if c.PEM == "" {
		return fmt.Errorf("[MTLS] pem is required when using mTLS or gRPC SDS")
	}
	if !paths.FileExists(c.PEM) {
		return fmt.Errorf("[MTLS] file not found: %s", c.PEM)
	}
	return nil
}

func (c *ServerConfig) needsMTLS() bool {
	if c.GRPCSDSServer.Enabled {
		return true
	}
	if c.HttpServer.Enabled && c.HttpServer.AuthMethod == HTTP_AUTH_MTLS {
		return true
	}
	return false
}

func (c *ServerConfig) SetDefault() {
	c.ACME = ACMEConfig{
		ChallengeType:         "dns",
		RenewTimeLeft:         "24h",
		CertLifeTime:          "168h",
		KeyType:               KeyTypeP384,
		MaxConcurrentOrders:   DefaultMaxConcurrentOrders,
		MaxCertPacks:          DefaultMaxCertPacks,
		NewPacksPerHour:       DefaultNewPacksPerHour,
		RenewTimeLeftDuration: 24 * time.Hour,
		CertLifeTimeDuration:  168 * time.Hour,
	}

	c.HttpServer = HttpServerConfig{
		Enabled:    false,
		Listen:     ":10001",
		APIPath:    "/",
		AuthMethod: HTTP_AUTH_TOKEN,
		Secure:     false,
	}

	c.GRPCSDSServer = GRPCServerConfig{
		Enabled:           false,
		Listen:            ":10002",
		MaxPacksPerStream: DefaultMaxPacksPerStream,
	}
}
