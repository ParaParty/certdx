package tasks

import (
	"fmt"

	"pkg.para.party/certdx/pkg/tools"
)

// MakeServer generates a server certificate signed by the certdx CA.
func MakeServer(name string, args []string) error {
	fs := newFlagSet(name)
	var (
		serverName = fs.StringP("name", "n", "", "Server certificate name (output filename)")
		domains    = fs.StringSliceP("dns-names", "d", []string{}, "Server certificate DNS names (comma-separated)")
		org        = fs.StringP("organization", "o", "CertDX Private", "Subject Organization")
		commonName = fs.StringP("common-name", "c", "CertDX Secret Discovery Service", "Subject Common Name")
		validFor   = registerValidForFlag(fs)
		keyType    = registerKeyTypeFlag(fs)
		dataDir    = registerDataDirFlag(fs)
		help       = fs.BoolP("help", "h", false, "Print help")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *help {
		fs.PrintDefaults()
		return nil
	}

	if *serverName == "" {
		return fmt.Errorf("--name is required")
	}

	if len(*domains) == 0 {
		return fmt.Errorf("--dns-names is required")
	}

	opts, err := validForOptions(fs, *validFor)
	if err != nil {
		return err
	}
	opts = append(opts, keyTypeOptions(*keyType)...)

	applyDataDir(*dataDir)

	if err := tools.MakeServerCert(*serverName, *org, *commonName, *domains, opts...); err != nil {
		return fmt.Errorf("create server cert: %w", err)
	}
	return nil
}
