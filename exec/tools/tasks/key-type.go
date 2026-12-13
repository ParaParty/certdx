package tasks

import (
	flag "github.com/spf13/pflag"
	"pkg.para.party/certdx/pkg/tools"
)

// keyTypeFlag is the name of the key algorithm option shared by make-ca,
// make-server and make-client.
const keyTypeFlag = "key-type"

// registerKeyTypeFlag adds --key-type to fs and returns a pointer to its
// value.
func registerKeyTypeFlag(fs *flag.FlagSet) *string {
	return fs.String(keyTypeFlag, tools.KeyTypeP384,
		`Key algorithm: "p384", or "p256" for peers that cannot use P-384`)
}

// keyTypeOptions turns --key-type into an issuance option; tools rejects
// unknown values.
func keyTypeOptions(keyType string) []tools.CertOption {
	return []tools.CertOption{tools.WithKeyType(keyType)}
}
