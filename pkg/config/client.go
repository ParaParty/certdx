package config

import (
	"crypto/x509"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"pkg.para.party/certdx/pkg/certverify"
	"pkg.para.party/certdx/pkg/domain"
	"pkg.para.party/certdx/pkg/paths"
)

type ClientConfig struct {
	Common ClientCommonConfig `toml:"Common" json:"common,omitempty"`

	Http struct {
		FailoverOnDomainsNotAllowed bool             `toml:"failoverOnDomainsNotAllowed" json:"failover_on_domains_not_allowed,omitempty"`
		MainServer                  ClientHttpServer `toml:"MainServer" json:"main_server,omitempty"`
		StandbyServer               ClientHttpServer `toml:"StandbyServer" json:"standby_server,omitempty"`
	} `toml:"Http" json:"http,omitempty"`

	GRPC struct {
		MainServer    ClientGRPCServer `toml:"MainServer" json:"main_server,omitempty"`
		StandbyServer ClientGRPCServer `toml:"StandbyServer" json:"standby_server,omitempty"`
	} `toml:"GRPC" json:"GRPC,omitempty"`

	Profiles ClientProfiles `toml:"Profile" json:"profiles,omitempty"`

	Certificates []ClientCertificate `toml:"Certificate" json:"certificates,omitempty"`
}

// AllActionsOneShot reports whether every configured certificate action can
// finish in a single run. Empty configurations never qualify.
func (c *ClientConfig) AllActionsOneShot() bool {
	if len(c.Certificates) == 0 {
		return false
	}
	for _, cert := range c.Certificates {
		if len(cert.Actions) == 0 {
			return false
		}
		for _, action := range cert.Actions {
			if !action.OneShot() {
				return false
			}
		}
	}
	return true
}

func (c *ClientConfig) Validate(optionList []ValidatingOption) error {
	option := makeValidatingConfiguration()
	for _, it := range optionList {
		it(option)
	}

	var ret []error

	if err := c.parseDuration(); err != nil {
		ret = append(ret, err)
	}

	roots, err := c.Common.loadTrustedRoots()
	if err != nil {
		ret = append(ret, err)
	}
	c.Common.Roots = roots

	if err := c.Profiles.Validate(); err != nil {
		ret = append(ret, err)
	}

	if len(c.Certificates) == 0 && !option.acceptEmptyCertificatesList {
		ret = append(ret, fmt.Errorf("no certificate configured"))
	}

	for i := range c.Certificates {
		cert := &c.Certificates[i]
		if err := cert.Validate(option); err != nil {
			ret = append(ret, err)
		}
		for _, action := range cert.Actions {
			if err := action.Validate(c); err != nil {
				ret = append(ret, fmt.Errorf("certificate %s: %w", cert.Name, err))
			}
		}
	}
	ret = append(ret, c.validateCollisions()...)

	switch c.Common.Mode {
	case CLIENT_MODE_HTTP:
		err := c.validateHttpMode()
		if err != nil {
			ret = append(ret, err)
		}
	case CLIENT_MODE_GRPC:
		err := c.validateGrpcMode()
		if err != nil {
			ret = append(ret, err)
		}
	default:
		ret = append(ret, fmt.Errorf("unsupported mode: %s", c.Common.Mode))
	}

	return errors.Join(ret...)
}

// validateCollisions rejects certificates that would overwrite each other at
// runtime. Domains must already be canonical.
func (c *ClientConfig) validateCollisions() []error {
	var ret []error
	byDomains := map[domain.Key]string{}
	byName := map[string]bool{}
	byFile := map[string]string{}

	for i := range c.Certificates {
		cert := &c.Certificates[i]

		key := domain.AsKey(cert.Domains)
		if prev, ok := byDomains[key]; ok && len(cert.Domains) > 0 {
			ret = append(ret, fmt.Errorf("certificate %s duplicates the domain set of certificate %s", cert.Name, prev))
		} else {
			byDomains[key] = cert.Name
		}

		// gRPC streams route certificates by name.
		if c.Common.Mode == CLIENT_MODE_GRPC {
			if byName[cert.Name] {
				ret = append(ret, fmt.Errorf("duplicate certificate name: %s", cert.Name))
			}
			byName[cert.Name] = true
		}

		for _, action := range cert.Actions {
			fa, ok := action.(*FileAction)
			if !ok {
				continue
			}
			p, _, err := fa.GetFullChainAndKeyPath(cert.Name)
			if err != nil {
				continue
			}
			// A relative savePath resolves against the client's working directory.
			if p, err = filepath.Abs(p); err != nil {
				continue
			}
			if prev, ok := byFile[p]; ok {
				ret = append(ret, fmt.Errorf("certificate %s: file update action writes %s, which certificate %s also writes", cert.Name, p, prev))
			} else {
				byFile[p] = cert.Name
			}
		}
	}
	return ret
}

func (c *ClientConfig) parseDuration() error {
	var err error
	c.Common.ReconnectDuration, err = time.ParseDuration(c.Common.ReconnectInterval)
	if err != nil {
		return fmt.Errorf("can not parse ReconnectInterval: %w", err)
	}
	return nil
}

func (c *ClientConfig) validateHttpMode() error {
	if c.Http.MainServer.Url == "" {
		return fmt.Errorf("http main server url is empty")
	}

	if err := c.Http.MainServer.Validate(); err != nil {
		return err
	}

	if c.Http.StandbyServer.Url != "" {
		if err := c.Http.StandbyServer.Validate(); err != nil {
			return err
		}
	}

	return nil
}

func (c *ClientConfig) validateGrpcMode() error {
	if c.GRPC.MainServer.Server == "" {
		return fmt.Errorf("grpc main server url is empty")
	}

	if err := c.GRPC.MainServer.Validate(); err != nil {
		return err
	}

	if c.GRPC.StandbyServer.Server != "" {
		if err := c.GRPC.StandbyServer.Validate(); err != nil {
			return err
		}
	}

	return nil
}

type ClientCommonConfig struct {
	RetryCount        int    `toml:"retryCount" json:"retry_count,omitempty"`
	Mode              string `toml:"mode" json:"mode,omitempty"`
	ReconnectInterval string `toml:"reconnectInterval" json:"reconnect_interval,omitempty"`

	// TrustedRoots, when set, makes the client accept only certificates
	// with a valid path to one of these roots: "system" for the system
	// store, or paths of PEM files of CA certificates. Unset, received
	// certificates get the structural chain check only.
	TrustedRoots []string `toml:"trustedRoots" json:"trusted_roots,omitempty"`

	ReconnectDuration time.Duration `toml:"-" json:"-"`
	// Roots is TrustedRoots loaded by Validate; nil when TrustedRoots is
	// empty.
	Roots *x509.CertPool `toml:"-" json:"-"`
}

func (c *ClientCommonConfig) loadTrustedRoots() (*x509.CertPool, error) {
	if len(c.TrustedRoots) == 0 {
		return nil, nil
	}
	return certverify.LoadRoots(c.TrustedRoots)
}

type ClientMtlsConfig struct {
	PEM string `toml:"pem" json:"pem,omitempty"`
}

func (c *ClientMtlsConfig) Validate() error {
	if !paths.FileExists(c.PEM) {
		return fmt.Errorf("file not found: %s", c.PEM)
	}

	return nil
}

type ClientHttpServer struct {
	Url        string `toml:"url" json:"url,omitempty"`
	AuthMethod string `toml:"authMethod" json:"authMethod,omitempty"`
	Token      string `toml:"token" json:"token,omitempty"`
	ClientMtlsConfig
}

func (c *ClientHttpServer) Validate() error {
	switch c.AuthMethod {
	case HTTP_AUTH_TOKEN:
		return nil
	case HTTP_AUTH_MTLS:
		return c.ClientMtlsConfig.Validate()
	default:
		return fmt.Errorf("http server %s: authMethod must be %q or %q, got %q", c.Url, HTTP_AUTH_TOKEN, HTTP_AUTH_MTLS, c.AuthMethod)
	}
}

type ClientGRPCServer struct {
	Server string `toml:"server" json:"server,omitempty"`
	ClientMtlsConfig
}

func (c *ClientGRPCServer) Validate() error {
	return c.ClientMtlsConfig.Validate()
}

type ClientCertificate struct {
	Name    string   `toml:"name" json:"name,omitempty"`
	Domains []string `toml:"domains" json:"domains,omitempty"`

	// RawActions is resolved into Actions by ClientConfig.DecodeActions,
	// which needs the decoder metadata that plain unmarshalling discards.
	RawActions []toml.Primitive     `toml:"UpdateAction" json:"-"`
	Actions    []UpdateActionConfig `toml:"-" json:"-"`
}

func (c *ClientCertificate) Validate(options *validatingConfiguration) error {
	if len(c.Domains) == 0 || c.Name == "" {
		return fmt.Errorf("wrong certificate configuration for %s", c.Name)
	}
	// Validate the list as written: Canonical drops blank names and a
	// trailing dot, which would hide entries like "" or "example.com..".
	if err := domain.ValidateNames(c.Domains); err != nil {
		return fmt.Errorf("certificate %s: %w", c.Name, err)
	}
	c.Domains = domain.Canonical(c.Domains)
	if len(c.Actions) == 0 && !options.acceptEmptyUpdateActions {
		return fmt.Errorf("certificate %s has no update action configured", c.Name)
	}
	return nil
}

// FileAction returns the certificate's first file update action, which is
// where previously saved material can be read back from at startup.
func (c *ClientCertificate) FileAction() (*FileAction, bool) {
	for _, action := range c.Actions {
		if it, ok := action.(*FileAction); ok {
			return it, true
		}
	}
	return nil, false
}

// ClientProfiles holds the named credential and connection settings that
// update actions reference by name. Names are scoped per profile type.
type ClientProfiles struct {
	TencentCloud []TencentCloudProfile `toml:"TencentCloud" json:"tencent_cloud,omitempty"`
	AliESA       []AliESAProfile       `toml:"AliESA" json:"ali_esa,omitempty"`
	Kubernetes   []KubernetesProfile   `toml:"Kubernetes" json:"kubernetes,omitempty"`
}

func (p *ClientProfiles) Validate() error {
	var ret []error

	tencentCloudNames := make(map[string]struct{}, len(p.TencentCloud))
	for _, it := range p.TencentCloud {
		if err := it.Validate(); err != nil {
			ret = append(ret, err)
			continue
		}
		if _, dup := tencentCloudNames[it.Name]; dup {
			ret = append(ret, fmt.Errorf("duplicated tencentCloud profile name: %s", it.Name))
			continue
		}
		tencentCloudNames[it.Name] = struct{}{}
	}

	aliESANames := make(map[string]struct{}, len(p.AliESA))
	for _, it := range p.AliESA {
		if err := it.Validate(); err != nil {
			ret = append(ret, err)
			continue
		}
		if _, dup := aliESANames[it.Name]; dup {
			ret = append(ret, fmt.Errorf("duplicated aliESA profile name: %s", it.Name))
			continue
		}
		aliESANames[it.Name] = struct{}{}
	}

	kubernetesNames := make(map[string]struct{}, len(p.Kubernetes))
	for _, it := range p.Kubernetes {
		if err := it.Validate(); err != nil {
			ret = append(ret, err)
			continue
		}
		if _, dup := kubernetesNames[it.Name]; dup {
			ret = append(ret, fmt.Errorf("duplicated kubernetes profile name: %s", it.Name))
			continue
		}
		kubernetesNames[it.Name] = struct{}{}
	}

	return errors.Join(ret...)
}

type TencentCloudProfile struct {
	Name      string `toml:"name" json:"name,omitempty"`
	SecretID  string `toml:"secretID" json:"secret_id,omitempty"`
	SecretKey string `toml:"secretKey" json:"secret_key,omitempty"`
	Endpoint  string `toml:"endpoint" json:"endpoint,omitempty"`
}

func (p *TencentCloudProfile) Validate() error {
	if p.Name == "" {
		return fmt.Errorf("tencentCloud profile has no name")
	}
	if p.SecretID == "" || p.SecretKey == "" {
		return fmt.Errorf("tencentCloud profile %s: secretID and secretKey are required", p.Name)
	}
	return nil
}

type AliESAProfile struct {
	Name            string `toml:"name" json:"name,omitempty"`
	AccessKeyID     string `toml:"accessKeyId" json:"access_key_id,omitempty"`
	AccessKeySecret string `toml:"accessKeySecret" json:"access_key_secret,omitempty"`
	SecurityToken   string `toml:"securityToken" json:"security_token,omitempty"`
	RegionID        string `toml:"regionId" json:"region_id,omitempty"`
	Endpoint        string `toml:"endpoint" json:"endpoint,omitempty"`
}

func (p *AliESAProfile) Validate() error {
	if p.Name == "" {
		return fmt.Errorf("aliESA profile has no name")
	}
	if p.AccessKeyID == "" || p.AccessKeySecret == "" {
		return fmt.Errorf("aliESA profile %s: accessKeyId and accessKeySecret are required", p.Name)
	}
	if strings.Contains(p.Endpoint, "/") {
		return fmt.Errorf("aliESA profile %s: endpoint must be a bare host name, got %q", p.Name, p.Endpoint)
	}
	return nil
}

type KubernetesProfile struct {
	// KubeConfig empty means in-cluster config, then the default client-go chain.
	KubeConfig string `toml:"kubeConfig" json:"kube_config,omitempty"`
	Name       string `toml:"name" json:"name,omitempty"`
}

func (p *KubernetesProfile) Validate() error {
	if p.Name == "" {
		return fmt.Errorf("kubernetes profile has no name")
	}
	if p.KubeConfig != "" && !paths.FileExists(p.KubeConfig) {
		return fmt.Errorf("kubernetes profile %s: file not found: %s", p.Name, p.KubeConfig)
	}
	return nil
}

func (c *ClientConfig) FindTencentCloudProfile(name string) (*TencentCloudProfile, bool) {
	for i := range c.Profiles.TencentCloud {
		if c.Profiles.TencentCloud[i].Name == name {
			return &c.Profiles.TencentCloud[i], true
		}
	}
	return nil, false
}

func (c *ClientConfig) FindAliESAProfile(name string) (*AliESAProfile, bool) {
	for i := range c.Profiles.AliESA {
		if c.Profiles.AliESA[i].Name == name {
			return &c.Profiles.AliESA[i], true
		}
	}
	return nil, false
}

func (c *ClientConfig) FindKubernetesProfile(name string) (*KubernetesProfile, bool) {
	for i := range c.Profiles.Kubernetes {
		if c.Profiles.Kubernetes[i].Name == name {
			return &c.Profiles.Kubernetes[i], true
		}
	}
	return nil, false
}

func (c *ClientConfig) SetDefault() {
	c.Common = ClientCommonConfig{
		RetryCount:        5,
		Mode:              CLIENT_MODE_HTTP,
		ReconnectInterval: "10m",
	}

	c.Http.MainServer.AuthMethod = HTTP_AUTH_TOKEN
	c.Http.StandbyServer.AuthMethod = HTTP_AUTH_TOKEN
}

type validatingConfiguration struct {
	acceptEmptyUpdateActions    bool
	acceptEmptyCertificatesList bool
}

func makeValidatingConfiguration() *validatingConfiguration {
	return &validatingConfiguration{
		acceptEmptyUpdateActions:    false,
		acceptEmptyCertificatesList: false,
	}
}

type ValidatingOption func(*validatingConfiguration)

func WithAcceptEmptyUpdateActions(value bool) ValidatingOption {
	return func(v *validatingConfiguration) {
		v.acceptEmptyUpdateActions = value
	}
}

func WithAcceptEmptyCertificatesList(value bool) ValidatingOption {
	return func(v *validatingConfiguration) {
		v.acceptEmptyCertificatesList = value
	}
}
