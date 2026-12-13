package client

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"pkg.para.party/certdx/pkg/config"
	"pkg.para.party/certdx/pkg/domain"
)

// Domain lists are validated as written in the config file, before
// canonicalization could drop a blank name or a second trailing dot.
func TestLoadConfigurationRejectsInvalidDomains(t *testing.T) {
	for _, list := range []string{
		`["example.com", ""]`,
		`["example.com", "."]`,
		`["example.com.."]`,
		`["a.example.com\u0000b.example.com"]`,
		`["K.example.com"]`,
	} {
		path := filepath.Join(t.TempDir(), "client.toml")
		conf := `[Common]
mode = "http"

[Http.MainServer]
url = "https://certdx.example.com/"
token = "t"

[[Certificate]]
name = "site"
domains = ` + list + "\n"
		if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
			t.Fatal(err)
		}
		d := MakeCertDXClientDaemon()
		err := d.LoadConfigurationAndValidateOpt(path, []config.ValidatingOption{config.WithAcceptEmptyUpdateActions(true)})
		if !errors.Is(err, domain.ErrInvalidName) {
			t.Errorf("domains = %s: err = %v, want ErrInvalidName", list, err)
		}
	}
}

func TestLoadConfigurationCanonicalizesValidDomains(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.toml")
	conf := `[Common]
mode = "http"

[Http.MainServer]
url = "https://certdx.example.com/"
token = "t"

[[Certificate]]
name = "site"
domains = ["WWW.Example.COM.", "example.com"]
`
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	d := MakeCertDXClientDaemon()
	if err := d.LoadConfigurationAndValidateOpt(path, []config.ValidatingOption{config.WithAcceptEmptyUpdateActions(true)}); err != nil {
		t.Fatal(err)
	}
	if got := d.Config.Certificates[0].Domains; len(got) != 2 || got[0] != "example.com" || got[1] != "www.example.com" {
		t.Fatalf("domains = %q, want [example.com www.example.com]", got)
	}
}
